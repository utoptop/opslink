use super::*;

#[test]
fn oauth_scope_and_audience_cannot_be_expanded() {
    let base = "https://ops.example.test";
    let resource = grant::resource("", base).unwrap();
    assert_eq!(resource, format!("{base}/mcp"));
    assert!(!grant::matches_resource(
        &resource,
        &format!("{base}/api/v1/client/mcp"),
        base
    ));
    assert!(!grant::matches_resource(
        &resource,
        "",
        "https://other.example.test"
    ));
    assert!(grant::requested("mcp:tools monitor", "mcp:tools").is_err());
    assert!(grant::requested("monitor", "monitor shell").is_err());
    assert!(grant::requested("mcp:tools", "invalid").is_err());
    assert_eq!(grant::requested("monitor", "").unwrap(), "monitor");
    assert!(parse_form_or_json(&HeaderMap::new(), b"scope=monitor&scope=shell").is_err());
    assert!(!valid_code_challenge(&"x".repeat(48)));
}

async fn oauth_post(router: &Router, path: &str, body: Value, cookie: &str) -> Response {
    router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .header("host", "ops.example.test")
                .header("cookie", cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn oauth_consent_storage_dispatch_refresh_and_revocation_stay_scoped() {
    use crate::api::client_api::{access::current, catalog};
    let (_dir, state, router, cookie) = setup_test_app().await;
    let redirect = "https://client.example.test/cb";
    let client = read_json(
        oauth_post(
            &router,
            "/oauth/register",
            json!({
                "client_name":"Test client", "redirect_uris":[redirect]
            }),
            "",
        )
        .await,
    )
    .await;
    let cid = &client["client_id"];
    let verifier = "a".repeat(64);
    let url = "/api/v1/oauth/authorize/decision";
    let mut decision = json!({
        "approved":true, "client_id":cid, "redirect_uri":redirect, "response_type":"code",
        "scope":"mcp:tools monitor", "code_challenge":pkce_s256(&verifier), "code_challenge_method":"S256"
    });
    let inspect = read_json(
        oauth_post(
            &router,
            "/api/v1/oauth/authorize/inspect",
            decision.clone(),
            &cookie,
        )
        .await,
    )
    .await;
    let host = inspect["overview"]["hosts"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let expected_tools = inspect["overview"]["host_presets"]["full"]["tools"].clone();
    decision["new_key"] = json!({"name":"Limited", "workspace_id":"foreign", "host_ids":[host], "host_preset":"full"});
    assert_eq!(
        oauth_post(&router, url, decision.clone(), &cookie)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    decision["new_key"]["workspace_id"] = json!("personal");
    let approval = oauth_post(&router, url, decision.clone(), &cookie).await;
    assert_eq!(approval.status(), StatusCode::OK);
    let grant = read_json(approval).await;
    let id = grant["key_id"].as_str().unwrap().to_owned();
    let kid = id.clone();
    let host_check = host.clone();
    state
        .db
        .with_conn(move |c| {
            let k = active(c, &kid)?;
            assert_eq!(k.hosts, vec![host_check]);
            assert_eq!(k.scopes, vec!["monitor"]);
            assert!(!k.direct);
            let mut expected: Vec<String> = serde_json::from_value(expected_tools)?;
            let mut actual = catalog::effective_tools(&k);
            actual.sort();
            expected.sort();
            assert_eq!(actual, expected);
            assert_eq!(
                c.query_row("SELECT count(*) FROM client_keys", [], |r| r
                    .get::<_, i64>(0))?,
                1
            );
            Ok(())
        })
        .await
        .unwrap();
    let redirect_url = Url::parse(grant["redirect_to"].as_str().unwrap()).unwrap();
    let code = redirect_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let mut exchange = json!({"client_id":cid,"grant_type":"authorization_code","code":code,
            "redirect_uri":redirect,"code_verifier":verifier,"resource":"https://ops.example.test/api/v1/client/mcp"});
    assert_eq!(
        oauth_post(&router, "/oauth/token", exchange.clone(), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    exchange["resource"] = json!("https://ops.example.test/mcp");
    let tokens = read_json(oauth_post(&router, "/oauth/token", exchange, "").await).await;
    let token = tokens["access_token"].as_str().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("ops.example.test"));
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    for path in [
        "/api/v1/client/mcp",
        "/api/v1/client/tools",
        "/api/v1/client/openapi.json",
    ] {
        assert!(authenticate_headers(&state, &headers, path).await.is_err());
    }
    let key = authenticate_headers(&state, &headers, "/mcp")
        .await
        .unwrap();
    assert!(key.serial < 0);
    assert!(
        catalog::dispatch(&state, &key, "hosts_list", json!({}))
            .await
            .is_ok()
    );
    assert!(
        catalog::dispatch(&state, &key, "host_metrics", json!({"host_id":"foreign"}))
            .await
            .is_err()
    );
    assert!(!catalog::allowed(&key, "server_exec"));
    assert!(!catalog::allowed(&key, "projects_list"));
    let mut refresh = json!({"client_id":cid,"grant_type":"refresh_token",
            "refresh_token":tokens["refresh_token"],"scope":"mcp:tools shell"});
    assert_eq!(
        oauth_post(&router, "/oauth/token", refresh.clone(), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    refresh["scope"] = json!("monitor");
    let rotated = read_json(oauth_post(&router, "/oauth/token", refresh.clone(), "").await).await;
    assert_eq!(rotated["scope"], "monitor");
    let new_access = rotated["access_token"].as_str().unwrap();
    assert!(
        authenticate_oauth_token(&state, new_access, &headers, "/mcp")
            .await
            .is_ok()
    );
    state
        .db
        .with_conn(move |c| {
            assert!(current(c, &key.id, key.generation, key.serial).is_err());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        oauth_post(&router, "/oauth/token", refresh, "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        authenticate_oauth_token(&state, new_access, &headers, "/mcp")
            .await
            .is_err()
    );

    decision.as_object_mut().unwrap().remove("new_key");
    decision["existing_key_id"] = json!(id);
    decision["existing_key_version"] = json!(0);
    assert_eq!(
        oauth_post(&router, url, decision.clone(), &cookie)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    decision["existing_key_version"] = json!(1);
    assert_eq!(
        oauth_post(&router, url, decision, &cookie).await.status(),
        StatusCode::OK
    );
    state
        .db
        .with_conn(move |c| {
            c.execute(
                "UPDATE client_keys SET generation=generation+1 WHERE id=?",
                [&id],
            )?;
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM oauth_auth_codes WHERE used_at IS NULL",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                0
            );
            Ok(())
        })
        .await
        .unwrap();
}

#[test]
fn oauth_explicit_account_permissions_never_infer_deletion() {
    for field in ["cloud_grants", "github_grants"] {
        let mut request = json!({"name":"test"});
        request[field] = json!([{"account_id":"sample","permission_preset":"read_write","allow_read":true,"allow_write":true}]);
        let mut key: access_center::SaveAccessKeyRequest =
            serde_json::from_value(request.clone()).unwrap();
        grant::prepare_key(&mut key, "mcp:tools").unwrap();
        let grants = if field == "cloud_grants" {
            json!(key.cloud_grants)
        } else {
            json!(key.github_grants)
        };
        assert_eq!(grants[0]["permission_preset"], "custom");
        assert_eq!(grants[0]["allow_delete"], "deny");
        request[field][0]["allow_delete"] = json!("allow");
        let mut key = serde_json::from_value(request).unwrap();
        assert!(grant::prepare_key(&mut key, "mcp:tools").is_err());
    }
}

#[tokio::test]
async fn oauth_admission_rechecks_scope_owner_expiry_and_key_rotation() {
    use crate::api::client_api::{access::current, catalog};
    let (_dir, state, _router, _cookie) = setup_test_app().await;
    state.db.with_conn(move |c| {
        c.execute_batch(r#"
            INSERT INTO oauth_clients(client_id,client_name) VALUES('demo','Example');
            INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
              VALUES('wide','owner','Wide','digest','hint','["monitor","shell"]',unixepoch()+600);
            INSERT INTO client_targets SELECT 'wide',id FROM hosts;
            INSERT INTO oauth_tokens(id,client_id,key_id,owner,scope,resource,access_token_hash,access_expires_at,refresh_expires_at)
              VALUES('session','demo','wide','owner','mcp:tools monitor','https://ops.example.test/mcp','hash',unixepoch()+300,unixepoch()+600);
        "#)?;
        let serial: i64 = c.query_row("SELECT -serial FROM oauth_token_serials WHERE token_id='session'", [], |r|r.get(0))?;
        assert!(serial < 0);
        let api_key = active(c,"wide")?;
        assert!(catalog::allowed(&api_key,"server_exec"));
        let check = || current(c,"wide",api_key.generation,serial);
        assert!(catalog::allowed(&check()?,"host_metrics"));
        assert!(!catalog::allowed(&check()?,"server_exec"));
        let preview=grant::preview(c,"wide","mcp:tools monitor","owner",api_key.access.version)?;
        assert_eq!(catalog::effective_tools(&preview),catalog::effective_tools(&check()?));
        assert!(grant::preview(c,"wide","mcp:tools monitor","other",api_key.access.version).is_err());
        assert!(grant::preview(c,"wide","mcp:tools monitor","owner",api_key.access.version+1).is_err());
        c.execute("UPDATE oauth_tokens SET owner='different' WHERE id='session'",[])?;
        assert!(check().is_err());
        c.execute("UPDATE oauth_tokens SET owner='owner',access_expires_at=unixepoch()-1 WHERE id='session'",[])?;
        assert!(check().is_err());
        c.execute("UPDATE oauth_tokens SET access_expires_at=unixepoch()+300 WHERE id='session'",[])?;
        assert!(check().is_ok());
        c.execute("UPDATE client_keys SET digest='rotated' WHERE id='wide'",[])?;
        assert!(check().is_err());
        assert!(active(c,"wide").is_ok());
        Ok(())
    }).await.unwrap();
}

#[test]
fn oauth_rejects_duplicate_hosts_and_contradictory_role_selection() {
    for request in [
        json!({"name":"test","host_ids":["h","h"]}),
        json!({"name":"test","host_ids":["h"],"host_roles":{"h":{"preset":"full","tools":["host_metrics"]}}}),
        json!({"name":"test","host_ids":["h"],"host_roles":{"h":{"preset":"custom","tools":["unknown_tool"]}}}),
    ] {
        let mut key = serde_json::from_value(request).unwrap();
        assert!(grant::prepare_key(&mut key, "mcp:tools").is_err());
    }
}

#[tokio::test]
async fn manual_oauth_registration_follows_identity_and_old_tokens_never_revive() {
    let (_dir, state, router, cookie) = setup_test_app().await;
    let client=read_json(oauth_post(&router,"/api/v1/access-center/oauth/clients",json!({
        "client_name":"Manual", "redirect_uris":["https://example.test/callback"], "token_endpoint_auth_method":"none"
    }),&cookie).await).await;
    let id = client["client_id"].as_str().unwrap().to_owned();
    state.db.with_conn(move |c|{
        grant::verify_owner(c,&id,"owner")?;
        c.execute_batch(r#"
            INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
              VALUES('grant','owner','Fixture','digest','hint','["monitor"]',unixepoch()+600);
        "#)?;
        c.execute("INSERT INTO oauth_tokens(id,client_id,key_id,owner,scope,resource,access_token_hash,access_expires_at,refresh_expires_at)
             VALUES('manual',?,'grant','owner','mcp:tools monitor','https://example.test/mcp','fixture',unixepoch()+300,unixepoch()+600)",[&id])?;
        // Profile changes invalidate the browser session before renaming.
        c.execute_batch("DELETE FROM sessions WHERE token_hash IN (SELECT token FROM identities WHERE username='owner');
            UPDATE users SET username='renamed' WHERE username='owner';
            INSERT INTO users(username,role,password) VALUES('owner','admin','fixture');")?;
        grant::verify_owner(c,&id,"renamed")?;
        assert!(grant::verify_owner(c,&id,"owner").is_err());
        assert!(active(c,"grant").is_err());
        assert!(c.prepare("SELECT 1 FROM oauth_tokens WHERE id='manual' AND revoked_at IS NOT NULL")?.exists([])?);
        c.execute("UPDATE users SET disabled=1 WHERE username='renamed'",[])?;
        assert!(grant::verify_owner(c,&id,"renamed").is_err());
        c.execute("UPDATE users SET disabled=0 WHERE username='renamed'",[])?;
        grant::verify_owner(c,&id,"renamed")?;
        assert!(active(c,"grant").is_err());
        Ok(())
    }).await.unwrap();
}
