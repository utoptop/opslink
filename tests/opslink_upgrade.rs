use aegis_ssh::{
    ai::{
        attachments::{Format, Upload, prepare},
        tools::execute_tool_call,
    },
    config::Config,
    db::Database,
    monitor::{alerts, collector::parse_sample_output},
    state::AppState,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use serde_json::json;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

async fn fixture() -> AppState {
    let db = Database::open_in_memory().unwrap();
    db.with_conn(|conn| {
        conn.execute_batch(
            "INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at)
            VALUES('test','node','localhost','ops','password','0','0')",
        )?;
        Ok(())
    })
    .await
    .unwrap();
    AppState::new(Config::from_env(), db)
}

#[test]
fn sampling_excludes_partitions_and_handles_resets_and_old_snapshots() {
    let raw = |n| {
        format!(
            "===AEGIS_BLOCK===\n8 0 sda 0 0 {n} 0 0 0 {n} 0\n8 1 sda1 0 0 {n} 0 0 0 {n} 0\n===AEGIS_THERMAL===\n61234\n65000\n-273000\n"
        )
    };
    let at = Instant::now();
    let (a, prev) = parse_sample_output("test", &raw(10), None, "0".into(), at);
    assert_eq!(a.disk_write_bps, None);
    let (b, next) = parse_sample_output(
        "test",
        &raw(18),
        Some(&prev),
        "1".into(),
        at + Duration::from_secs(2),
    );
    assert_eq!(b.disk_read_bps, Some(2048.));
    assert_eq!(b.temperature_c, Some(65.));
    let (c, _) = parse_sample_output(
        "test",
        &raw(2),
        Some(&next),
        "2".into(),
        at + Duration::from_secs(3),
    );
    assert_eq!(c.disk_write_bps, None);
    let mut legacy = serde_json::to_value(b).unwrap();
    for k in ["disk_write_bps", "disk_read_bps", "temperature_c"] {
        legacy.as_object_mut().unwrap().remove(k);
    }
    assert!(serde_json::from_value::<aegis_ssh::monitor::HostSnapshot>(legacy).is_ok());
}

#[tokio::test]
async fn alert_deduplication_and_recovery_require_real_samples() {
    let state = fixture().await;
    let (mut sample, _) = parse_sample_output("test", "", None, "0".into(), Instant::now());
    let count = || {
        state.db.with_conn(|conn| {
            Ok(conn.query_row(
                "SELECT count(*),count(resolved_at) FROM monitor_incidents",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?)
        })
    };
    for cpu in [81., 94., 95.] {
        sample.cpu_percent = Some(cpu);
        alerts::record(&state.db, "test", Some(&sample))
            .await
            .unwrap();
    }
    assert_eq!(count().await.unwrap(), (1, 0));
    alerts::record(&state.db, "test", None).await.unwrap();
    assert_eq!(count().await.unwrap(), (2, 0));
    sample.cpu_percent = None;
    alerts::record(&state.db, "test", Some(&sample))
        .await
        .unwrap();
    assert_eq!(count().await.unwrap(), (2, 1));
    sample.cpu_percent = Some(30.);
    alerts::record(&state.db, "test", Some(&sample))
        .await
        .unwrap();
    assert_eq!(count().await.unwrap(), (2, 2));
}

#[tokio::test]
async fn full_window_and_agent_history_are_scoped_and_preserve_peaks() {
    let state = fixture().await;
    let now = Utc::now();
    state.db.with_conn(move |conn|{
        let tx=conn.unchecked_transaction()?;
        for i in 0..4320 {
            let ts=(now-chrono::Duration::seconds((4319-i)*20)).to_rfc3339();
            tx.execute("INSERT INTO host_metrics(host_id,sampled_at,cpu_percent,payload_json) VALUES('test',?1,?2,?3)",
                rusqlite::params![ts,if i==35 {99}else{10},i.to_string()])?;
        }
        tx.commit()?;
        Ok(())
    }).await.unwrap();
    for limit in [1, 2, 120, 360] {
        let rows = state
            .db
            .list_host_metric_payloads_since("test".into(), "0".into(), limit)
            .await
            .unwrap();
        assert_eq!(rows.len(), limit);
        assert_eq!(rows.last().unwrap(), "4319");
        if limit > 1 {
            assert_eq!(rows.first().unwrap(), "0");
        }
    }
    let targets = vec![("test".to_string(), "node".to_string())];
    let result = execute_tool_call(
        &state,
        &targets,
        "test",
        "get_metric_history",
        &json!({"minutes":1440}),
    )
    .await;
    assert!(result.ok);
    assert_eq!(result.result_json["buckets"][0]["cpu_max"], 99.);
    state.db.with_conn(move |conn|{
        conn.execute("INSERT INTO host_metrics(host_id,sampled_at,cpu_percent,payload_json) VALUES('test',?1,87,'{}')",
            [(Utc::now()-chrono::Duration::days(28)).to_rfc3339()])?;
        conn.execute("DELETE FROM host_metrics WHERE sampled_at<?1",[(Utc::now()-chrono::Duration::days(2)).to_rfc3339()])?;
        Ok(())
    }).await.unwrap();
    let month = execute_tool_call(
        &state, &targets, "test", "get_metric_history", &json!({"minutes":43200}),
    ).await;
    assert!(month.ok);
    assert_eq!(month.result_json["source"], "hourly");
    assert_eq!(month.result_json["buckets"][0]["cpu_max"], 87.);
    assert!(month.result_json["buckets"][0]["ram_max"].is_null());
    assert_eq!(month.result_json["buckets"].as_array().unwrap().last().unwrap()["cpu_max"], 99.);

    assert!(
        !execute_tool_call(
            &state,
            &targets,
            "test",
            "get_metric_history",
            &json!({"host":"other"})
        )
        .await
        .ok
    );
}

#[tokio::test]
async fn files_are_redacted_encrypted_bounded_and_mapped_to_all_wire_formats() {
    let state = fixture().await;
    state
        .vault
        .setup(
            &state.db,
            Zeroizing::new("temporary fixture password".to_string()),
        )
        .await
        .unwrap();
    let file = |name: &str, mime: &str, bytes: &[u8]| -> Upload {
        serde_json::from_value(json!({"name":name,"mime":mime,"data":STANDARD.encode(bytes)}))
            .unwrap()
    };
    let mut prompt = String::from("Review");
    let (saved, media) = prepare(
        &state,
        vec![
            file("a.txt", "text/plain", b"password=do-not-send\nkeep=true"),
            file("a.pdf", "application/pdf", b"%PDF-1.4"),
            file("a.png", "image/png", b"\x89PNG\r\n\x1a\nfixture"),
        ],
        &mut prompt,
    )
    .await
    .unwrap();
    assert!(!prompt.contains("do-not-send") && prompt.contains("keep=true"));
    assert!(
        !serde_json::to_string(&saved)
            .unwrap()
            .contains("encrypted_data")
    );
    assert_eq!(media[0].part(Format::Chat)["type"], "file");
    assert_eq!(media[0].part(Format::Responses)["type"], "input_file");
    assert_eq!(
        media[0].part(Format::Gemini)["inlineData"]["mimeType"],
        "application/pdf"
    );
    assert_eq!(media[1].part(Format::Chat)["type"], "image_url");
    assert_eq!(media[1].part(Format::Responses)["type"], "input_image");
    assert_eq!(
        media[1].part(Format::Gemini)["inlineData"]["mimeType"],
        "image/png"
    );
    for bad in [
        file("x.png", "image/png", b"<svg>"),
        file("x", "text/plain", b"\0"),
        file("x", "text/plain", &vec![b'a'; 131073]),
    ] {
        assert!(prepare(&state, vec![bad], &mut prompt).await.is_err());
    }
    state.vault.lock().await;
    assert!(
        prepare(&state, vec![file("x", "text/plain", b"data")], &mut prompt)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn background_reads_do_not_refresh_vault_activity() {
    let state = fixture().await;
    let vault = aegis_ssh::security::vault::VaultManager::new(1);
    vault
        .setup(
            &state.db,
            Zeroizing::new("temporary test password".to_string()),
        )
        .await
        .unwrap();
    let ciphertext = vault.encrypt(b"test", "demo").await.unwrap();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(240)).await;
        vault.ensure_unlocked().await.unwrap();
        vault.decrypt(b"test", &ciphertext).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(360)).await;
    assert!(!vault.is_unlocked().await);
}
