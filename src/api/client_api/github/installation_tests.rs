#[test]
fn github_app_selection_and_identifiers_are_unambiguous() {
    let apps = vec![
        json!({"app_id":"11","slug":"alpha","install_url":"first"}),
        json!({"app_id":"22","slug":"beta","install_url":"second"}),
    ];
    let flow = json!({"app_id":"22","enabled":true,"installations":[{"id":220}]});
    let view = legacy_app_view(&apps, &flow);
    assert_eq!(view["app_id"], "22");
    assert_eq!(view["slug"], "beta");
    assert_eq!(view["install_url"], "second");
    assert_eq!(view["installations"][0]["id"], 220);
    let hidden = legacy_app_view(&apps[..1], &flow);
    assert_eq!(hidden["configured"], false);
    assert_eq!(hidden["installations"], json!([]));
    assert_eq!(legacy_app_view(&apps, &json!({}))["enabled"], false);
    for invalid in [
        "app-0-220-x",
        "app-11-0-x",
        "app-11-22-",
        "app-11-22-x/y",
        "app-011-22-a",
        "app-11-022-x",
        "app-11-18446744073709551615-x",
    ] {
        assert!(AppReference::from_account(invalid).is_err());
    }
}

#[tokio::test]
async fn github_app_pins_only_complete_authenticated_legacy_references() -> AppResult<()> {
    Database::open_in_memory()?.with_conn(|c| {
        let id="app-11-110-legacy";
        for key in [id,"app-11-110-alias","app-11-111-partial","app-11-112-swap"] {
            c.execute("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES(?,'github',?,'fixture')",[key,key])?;
            c.execute("INSERT INTO github_account_meta(account_id,auth_kind) VALUES(?,'github_app')",[key])?;
        }
        assert!(check_app_reference(c,id,"22",110).is_err());
        assert!(check_app_reference(c,id,"11",220).is_err());
        check_app_reference(c,id,"11",110)?;
        check_app_reference(c,id,"11",110)?;
        assert!(check_app_reference(c,"app-11-110-alias","11",110).is_err());
        c.execute("UPDATE github_account_meta SET app_id='11' WHERE account_id='app-11-111-partial'",[])?;
        c.execute("UPDATE github_account_meta SET app_id='22',installation_id=112 WHERE account_id='app-11-112-swap'",[])?;
        assert!(check_app_reference(c,"app-11-111-partial","11",111).is_err());
        assert!(check_app_reference(c,"app-11-112-swap","11",112).is_err());
        Ok(())
    }).await
}

async fn app_fixture(
    st: &AppState,
    id: &'static str,
    app_id: &'static str,
    install: i64,
) -> AppResult<()> {
    let key = std::process::Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .unwrap();
    assert!(key.status.success());
    let client = format!("client{id}");
    let slug = format!("test-app-{app_id}");
    let registration = json!({"app_id":app_id,"slug":slug,"client_id":client,
        "client_secret":"fixture-secret","private_key":String::from_utf8(key.stdout).unwrap()});
    let aad = format!("opslink:github-app:registration:v2:{app_id}");
    let secret = st
        .vault
        .encrypt(aad.as_bytes(), &registration.to_string())
        .await?;
    let cipher = st
        .vault
        .encrypt(
            key_aad(id).as_bytes(),
            &json!({"app_id":app_id,"installation":install}).to_string(),
        )
        .await?;
    st.db.with_conn(move|c| {
        c.execute("INSERT INTO github_apps(app_id,slug,client_id,creator,visibility,permissions,secret)
             VALUES(?,?,?,'admin','private','{}',?)",params![app_id,slug,client,secret])?;
        c.execute("INSERT INTO project_keys(id,kind,label,ciphertext) VALUES(?,'github',?,?)",params![id,id,cipher])?;
        let (name,kind)=if app_id=="11" { ("alice","User") } else { ("org","Organization") };
        c.execute("INSERT INTO github_account_meta(account_id,auth_kind,app_id,installation_id,github_id,github_login,account_type)
            VALUES(?,'github_app',?,?,?,?,?)",params![id,app_id,install,install+1,name,kind])?;
        c.execute("INSERT INTO jobs(kind,target,actor,status) VALUES('github.install',?,'admin','success')",[id])?;
        Ok(())
    }).await
}

#[tokio::test]
async fn github_multi_app_isolates_mint_read_write_and_locked_rotation() -> AppResult<()> {
    const A: &str = "app-11-110-alpha";
    const B: &str = "app-22-220-beta";
    const TA: &str = "test-installation-alpha";
    const TB: &str = "test-installation-beta";
    let hits = Arc::new(AtomicUsize::new(0));
    let writes = hits.clone();
    let expanded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scope = expanded.clone();
    let server=Router::new().fallback(any(move |method:Method,uri:axum::http::Uri,headers:HeaderMap| {
        let writes=writes.clone();
        let scope=scope.clone();
        async move {
            let auth=headers.get("authorization").and_then(|v|v.to_str().ok())
                .and_then(|v|v.strip_prefix("Bearer ")).unwrap_or_default();
            let path=uri.path();
            if path.ends_with("/access_tokens") && method==Method::POST {
                let claims=auth.split('.').nth(1).and_then(|p|URL_SAFE_NO_PAD.decode(p).ok())
                    .and_then(|p|serde_json::from_slice::<Value>(&p).ok()).unwrap_or_default();
                let (token,level) = match (path,claims["iss"].as_str()) {
                    ("/app/installations/110/access_tokens",Some("clientapp-11-110-alpha")) => (TA,"read"),
                    ("/app/installations/220/access_tokens",Some("clientapp-22-220-beta")) => (TB,"write"),
                    _ => return StatusCode::UNAUTHORIZED.into_response(),
                };
                let mut permissions=json!({"metadata":"read","issues":level,"unsafe":"value"});
                permissions[if token==TA {"administration"}else{"repository_creation"}]=json!("write");
                let selection=if token==TA && scope.load(Ordering::SeqCst) {"all"}else{"selected"};
                return Json(json!({"token":token,"expires_at":"2099-01-01T00:00:00Z","repository_selection":selection,
                    "permissions":permissions})).into_response();
            }
            let id=match auth {TA=>11, TB=>22, _=>return StatusCode::UNAUTHORIZED.into_response()};
            match (method.as_str(),path) {
                ("GET","/repos/org/example") => Json(json!({"id":id,"full_name":"org/example","default_branch":"main"})).into_response(),
                ("POST","/user/repos") if auth==TA => {
                    writes.fetch_add(1,Ordering::SeqCst);
                    (StatusCode::CREATED,Json(json!({"id":100,"full_name":"alice/green"}))).into_response()
                }
                ("POST","/orgs/org/repos") if auth==TB => {
                    writes.fetch_add(1,Ordering::SeqCst);
                    (StatusCode::CREATED,Json(json!({"id":200,"full_name":"org/green"}))).into_response()
                }
                ("POST","/repos/org/example/issues") if auth==TB => {
                    writes.fetch_add(1,Ordering::SeqCst);
                    (StatusCode::CREATED,Json(json!({"number":42}))).into_response()
                }
                _=> StatusCode::NOT_FOUND.into_response(),
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _api =
        lock_test_github_api_base(format!("http://{}", listener.local_addr().unwrap())).await;
    tokio::spawn(async move {
        let _ = axum::serve(listener, server).await;
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config::from_env();
    cfg.data_dir = dir.path().join("data");
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    let key = dir.path().join("unattended.key");
    std::fs::write(&key, rand::random::<[u8; 32]>()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let _root = unattended::lock_test_key_file(key).await;
    let db = Database::open_in_memory()?;
    let st = AppState::new(cfg, db.clone());
    st.vault
        .setup(&db, Zeroizing::new("fixture-only-passphrase".into()))
        .await?;
    let cookie = setup_admin_session(&st).await;
    let app = crate::build_router(st.clone());
    app_fixture(&st, A, "11", 110).await?;
    app_fixture(&st, B, "22", 220).await?;
    let (status, _, list) = http_json(
        &app,
        Method::GET,
        "/api/v1/github/accounts",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["github_apps"].as_array().unwrap().len(), 2);
    assert!(!list.to_string().contains("PRIVATE KEY"));
    assert!(!list.to_string().contains("fixture-secret"));

    for (account, expected) in [(A, 11), (B, 22)] {
        let data = plan_post(
            &app,
            &cookie,
            json!({"operation":"repos.get","account_id":account,"owner":"org","repo":"example"}),
        )
        .await;
        assert_eq!(data["data"]["id"], expected);
    }
    let issue = |id: &str| json!({"operation":"issues.create","account_id":id,"owner":"org","repo":"example","body":{"title":"fixture"}});
    let (denied, details) = admin_post(&app, &cookie, "/api/v1/github/operations", issue(A)).await;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert_eq!(details["code"], "GITHUB_APP_PERMISSION");
    let preview = plan_post(&app, &cookie, issue(B)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        decision(&app, &cookie, &preview["plan"], "approve").await.0,
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let create = |id: &str, op: &str, owner: &str| {
        json!({
            "account_id":id,"operation":op,"owner":owner,
            "body":{"name":"green","private":true},"idempotency_key":Uuid::new_v4().to_string()
        })
    };
    for invalid in [
        create(A, "repos.create", "bob"),
        create(A, "orgs.create_repo", "org"),
        create(B, "repos.create", ""),
        create(B, "orgs.create_repo", "wrong"),
    ] {
        assert_eq!(
            admin_post(&app, &cookie, "/api/v1/github/operations", invalid)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    let personal = plan_post(&app, &cookie, create(A, "repos.create", "")).await;
    assert_eq!(
        personal["plan"]["preview"]["installation_owner"]["full_name"],
        "alice/green"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        decision(&app, &cookie, &personal["plan"], "approve")
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let (s, key) = admin_post(
        &app,
        &cookie,
        "/api/v1/access-center/keys",
        json!({
            "name":"limited writer","workspace_id":"personal","days":1,"run_mode":"manual",
            "github_grants":[{"account_id":B,"permission_preset":"read_write"}]
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let agent = key["token"].as_str().unwrap();
    let request = |name: &str, params: Value| {
        let uri = if name == "capabilities" {
            "/api/v1/client/tools/github_capabilities"
        } else {
            "/api/v1/client/tools/github_operation"
        };
        http_json(&app, Method::POST, uri, None, Some(agent), Some(params))
    };
    let run_org = || request("invoke", create(B, "orgs.create_repo", "org"));
    assert_eq!(run_org().await.0, StatusCode::FORBIDDEN);
    let (s,_,_)=http_json(&app,Method::PUT,&format!("/api/v1/github/accounts/{B}/policy"),Some(&cookie),None,Some(json!({
        "revision":0,"paused":false,"branches":[],"operations":["repos.create","orgs.create_repo"]
    }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, caps) = request("capabilities", json!({"account_id":B})).await;
    assert_eq!(s, StatusCode::OK);
    let ops = caps["operations"].as_array().unwrap();
    assert!(ops.iter().any(|op| op["name"] == "orgs.create_repo"));
    assert!(!ops.iter().any(|op| op["name"] == "repos.create"));
    assert_eq!(
        request("invoke", create(B, "orgs.create_repo", "other"))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, _, preview) = run_org().await;
    assert_eq!(s, StatusCode::OK, "{}", preview["code"]);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        decision(&app, &cookie, &preview["plan"], "approve").await.0,
        StatusCode::OK
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let (status,key)=admin_post(&app,&cookie,"/api/v1/access-center/keys",json!({
        "name":"two installations","workspace_id":"personal","days":1,"run_mode":"unattended",
        "github_grants":[{"account_id":A,"permission_preset":"read"},{"account_id":B,"permission_preset":"read"}]
    })).await;
    assert_eq!(status, StatusCode::OK, "{}", key["code"]);
    let api_key = key["token"].as_str().unwrap();
    st.vault.lock().await;
    let query = |id: &str| json!({"account_id":id,"method":"GET","path":"/repos/org/example"});
    let route = "/api/v1/client/tools/github_api_call";
    for (account, expected) in [(A, 11), (B, 22)] {
        let (s, _, out) = http_json(
            &app,
            Method::POST,
            route,
            None,
            Some(api_key),
            Some(query(account)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", out["code"]);
        assert_eq!(out["body"]["id"], expected);
    }
    db.with_conn(|c| {
        for (account, permission) in [(A, "read"), (B, "write")] {
            let p: String = c.query_row(
                "SELECT permissions_json FROM github_account_meta WHERE account_id=?",
                [account],
                |r| r.get(0),
            )?;
            let mut expected = json!({"metadata":"read","issues":permission});
            expected[if account == A {
                "administration"
            } else {
                "repository_creation"
            }] = json!("write");
            assert_eq!(serde_json::from_str::<Value>(&p)?, expected);
        }
        c.execute(
            "UPDATE github_apps SET secret=secret||'rotated',version=version+1 WHERE app_id='22'",
            [],
        )?;
        Ok(())
    })
    .await?;
    let (s, _, _) = http_json(
        &app,
        Method::POST,
        route,
        None,
        Some(api_key),
        Some(query(B)),
    )
    .await;
    assert_ne!(s, StatusCode::OK);
    let (s, _, out) = http_json(
        &app,
        Method::POST,
        route,
        None,
        Some(api_key),
        Some(query(A)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", out["code"]);
    assert_eq!(out["body"]["id"], 11);
    // selected -> all is a new grant boundary. Persist revocation while
    // rejecting the current request before a repository read.
    expanded.store(true, Ordering::SeqCst);
    assert_ne!(
        http_json(
            &app,
            Method::POST,
            route,
            None,
            Some(api_key),
            Some(query(A))
        )
        .await
        .0,
        StatusCode::OK
    );
    db.with_conn(|c| {
        assert!(!c.prepare("SELECT 1 FROM access_key_github_grants WHERE account_id=?")?.exists([A])?);
        assert!(c.prepare("SELECT 1 FROM github_account_meta WHERE account_id=? AND repository_selection='all'")?.exists([A])?);
        Ok(())
    }).await?;
    Ok(())
}
