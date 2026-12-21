use crate::{
    db::Database, error::AppResult, monitor::HostSnapshot, security::auth::AuthSession,
    state::AppState,
};
use axum::{Json, extract::State};
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Serialize)]
pub struct Alert {
    pub key: String,
    pub severity: &'static str,
    pub message: String,
}

pub fn evaluate(s: &HostSnapshot) -> Vec<Alert> {
    thresholds(s, &crate::api::ops::Policy::default())
}
pub(crate) fn thresholds(s: &HostSnapshot, p: &crate::api::ops::Policy) -> Vec<Alert> {
    let mut out = Vec::new();
    let mut threshold = |name: &str, value: f64, warn: f64, critical: f64, unit: &str| {
        if value >= warn {
            out.push(Alert {
                key: name.into(),
                severity: if value >= critical {
                    "critical"
                } else {
                    "warning"
                },
                message: format!("{name} · {value:.1}{unit}"),
            });
        }
    };
    if let Some(cpu) = s.cpu_percent {
        threshold("CPU", cpu, p.cpu as f64, 90., "%");
    }
    threshold("RAM", s.mem_used_percent, p.ram as f64, 90., "%");
    if let Some(temp) = s.temperature_c {
        threshold("Temperature", temp, 80., 90., "°C");
    }
    for d in &s.disks {
        if !super::collector::capacity_device(&d.filesystem, &d.mount_point) {
            continue;
        }
        threshold(
            &format!("Disk {}", d.mount_point),
            d.used_percent,
            p.disk as f64,
            90.,
            "%",
        );
    }
    for c in &s.containers {
        let unhealthy = c.status.to_ascii_lowercase().contains("unhealthy");
        if unhealthy || matches!(c.state.as_str(), "restarting" | "dead") {
            out.push(Alert {
                key: format!("Docker {}", c.name),
                severity: if unhealthy { "critical" } else { "warning" },
                message: format!(
                    "{} · {}",
                    c.name,
                    if unhealthy { "unhealthy" } else { &c.state }
                ),
            });
        }
    }
    out
}

// A missed sample is evidence of a collection failure, never evidence of recovery.
pub async fn record(db: &Database, host_id: &str, sample: Option<&HostSnapshot>) -> AppResult<()> {
    record_state(db, host_id, sample, "SSH · sample failed").await
}
pub(super) async fn record_state(
    db: &Database,
    host_id: &str,
    sample: Option<&HostSnapshot>,
    reason: &'static str,
) -> AppResult<()> {
    let settings = super::policy::one(db, host_id).await?;
    let policy = settings.policy(&crate::api::ops::policy(db).await?);
    let host_id = host_id.to_owned();
    let alerts = sample.map(|s| thresholds(s, &policy)).unwrap_or_else(|| {
        vec![Alert {
            key: if settings.heartbeat.is_some() {
                "Agent"
            } else {
                "SSH"
            }
            .into(),
            severity: "critical",
            message: reason.into(),
        }]
    });
    let offline = sample.is_none();
    let cpu_missing = sample.is_some_and(|s| s.cpu_percent.is_none());
    let docker_missing = sample.is_some_and(|s| !s.docker_available);
    let temp_missing = sample.is_some_and(|s| s.temperature_c.is_none());
    let disk_missing = sample.is_some_and(|s| s.disks.is_empty());
    db.with_conn(move |conn| {
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        let mut open = tx.prepare("SELECT metric,id FROM monitor_incidents WHERE host_id=?1 AND resolved_at IS NULL")?
            .query_map([&host_id], |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?)))?
            .collect::<Result<HashMap<_,_>,_>>()?;
        for alert in alerts {
            if let Some(id) = open.remove(&alert.key) {
                tx.execute("UPDATE monitor_incidents SET severity=?1,message=?2,last_seen=?3 WHERE id=?4", params![alert.severity,alert.message,now,id])?;
            } else {
                tx.execute("INSERT INTO monitor_incidents(host_id,metric,severity,message,started_at,last_seen) VALUES(?1,?2,?3,?4,?5,?5)",
                    params![host_id,alert.key,alert.severity,alert.message,now])?;
            }
        }
        if !offline {
            for (key,id) in open {
                if (cpu_missing && key=="CPU") || (temp_missing && key=="Temperature") || (docker_missing && key.starts_with("Docker ")) || (disk_missing && key.starts_with("Disk ")) {continue;}
                tx.execute("UPDATE monitor_incidents SET resolved_at=?1 WHERE id=?2", params![now,id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }).await
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    auth.identity.admin()?;
    let items = state.db.with_conn(|conn| {
        let mut stmt=conn.prepare("SELECT i.id,i.host_id,h.name,i.severity,i.message,i.started_at,i.last_seen,i.resolved_at
            FROM monitor_incidents i JOIN hosts h ON h.id=i.host_id ORDER BY (resolved_at IS NULL) DESC, coalesce(resolved_at,last_seen) DESC LIMIT 200")?;
        let rows=stmt.query_map([], |r| Ok(serde_json::json!({
            "id":r.get::<_,i64>(0)?, "host_id":r.get::<_,String>(1)?, "host_name":r.get::<_,String>(2)?,
            "severity":r.get::<_,String>(3)?, "message":r.get::<_,String>(4)?,
            "started_at":r.get::<_,String>(5)?, "last_seen":r.get::<_,String>(6)?, "resolved_at":r.get::<_,Option<String>>(7)?
        })))?;
        Ok(rows.collect::<Result<Vec<_>,_>>()?)
    }).await?;
    Ok(Json(items))
}
