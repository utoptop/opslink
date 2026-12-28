// The mock exercises failure/race paths. An opt-in live test below uses the
// installed GitHub CLI, keeping its login out of the fixture database.
async fn operation_session() -> AppResult<(AppState, Router, String)> {
    let db = Database::open_in_memory()?;
    let st = AppState::new(crate::config::Config::from_env(), db.clone());
    st.vault
        .setup(&db, Zeroizing::new("opslink-test-only-passphrase".into()))
        .await?;
    let cookie = setup_admin_session(&st).await;
    let router = crate::build_router(st.clone());
    Ok((st, router, cookie))
}
async fn admin_post(app: &Router, cookie: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let (status, _, response) =
        http_json(app, Method::POST, path, Some(cookie), None, Some(body)).await;
    (status, response)
}
async fn plan_post(app: &Router, cookie: &str, body: Value) -> Value {
    let (status, resp) = admin_post(app, cookie, "/api/v1/github/operations", body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Operation rejected: {}",
        resp["code"]
    );
    resp
}
async fn decision(app: &Router, cookie: &str, plan: &Value, choice: &str) -> (StatusCode, Value) {
    let path = format!(
        "/api/v1/github/plans/{}/decision",
        plan["id"].as_str().unwrap()
    );
    admin_post(
        app,
        cookie,
        &path,
        json!({"decision":choice,"digest":plan["digest"]}),
    )
    .await
}
async fn bind_fixture(app: &Router, cookie: &str, token: &str) -> String {
    let (s, r) = admin_post(
        app,
        cookie,
        "/api/v1/github/accounts",
        json!({"label":"Sandbox","token":token,"verify":true}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "account error: {}", r["code"]);
    assert_eq!(r["verification"]["verified"], true);
    r["account_id"].as_str().unwrap().to_owned()
}
#[tokio::test]
async fn github_approval_idempotency_drift_and_restart() -> AppResult<()> {
    let token = "local-test-auth-opslink-123456";
    let hits = Arc::new(AtomicUsize::new(0));
    let url =
        spawn_mock_github_server(Arc::new(std::sync::RwLock::new(token.into())), hits.clone())
            .await;
    let _guard = lock_test_github_api_base(url).await;
    let (st, app, cookie) = operation_session().await?;
    let account = bind_fixture(&app, &cookie, token).await;
    let input = json!({"account_id":account,"operation":"issues.create","owner":"kiran-test","repo":"ix-web","body":{"title":"test human approval"},"idempotency_key":"request_A"});
    let p = plan_post(&app, &cookie, input.clone()).await["plan"].clone();
    assert_eq!(p["status"], "pending");
    assert_eq!(
        plan_post(&app, &cookie, input.clone()).await["plan"]["id"],
        p["id"]
    );
    let mut other = input.clone();
    other["body"]["title"] = json!("different");
    assert_eq!(
        admin_post(&app, &cookie, "/api/v1/github/operations", other)
            .await
            .0,
        StatusCode::CONFLICT
    );
    let mut changed = p.clone();
    changed["digest"] = json!("wrong");
    assert_eq!(
        decision(&app, &cookie, &changed, "approve").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    st.db
        .with_conn(|c| {
            let payload: String =
                c.query_row("SELECT payload FROM github_plans", [], |r| r.get(0))?;
            assert!(!payload.contains("test human approval"));
            Ok(())
        })
        .await?;
    let (a, b) = tokio::join!(
        decision(&app, &cookie, &p, "approve"),
        decision(&app, &cookie, &p, "approve")
    );
    assert!(matches!(
        (a.0, b.0),
        (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        plan_post(&app, &cookie, input.clone()).await["plan"]["status"],
        "success"
    );
    let (s, _, page) = http_json(
        &app,
        Method::GET,
        &format!("/api/v1/github/audit?account_id={account}&limit=1"),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page["items"][0]["status"], "success");
    assert!(page["next_before"].is_i64());
    assert!(!page.to_string().contains("test human approval"));
    let mut i = input.clone();
    i["idempotency_key"] = json!("B");
    let cancelled = plan_post(&app, &cookie, i.clone()).await;
    assert_eq!(
        decision(&app, &cookie, &cancelled["plan"], "cancel")
            .await
            .1["status"],
        "cancelled"
    );
    assert_eq!(
        decision(&app, &cookie, &cancelled["plan"], "approve")
            .await
            .0,
        StatusCode::CONFLICT
    );
    i["idempotency_key"] = json!("C");
    let expired = plan_post(&app, &cookie, i.clone()).await;
    st.db
        .with_conn(|c| {
            c.execute(
                "UPDATE github_plans SET expires_at=0 WHERE status='pending'",
                [],
            )?;
            Ok(())
        })
        .await?;
    assert_eq!(
        decision(&app, &cookie, &expired["plan"], "approve").await.0,
        StatusCode::CONFLICT
    );
    i["idempotency_key"] = json!("D");
    let changed = plan_post(&app, &cookie, i).await;
    st.db
        .with_conn(|c| {
            c.execute("UPDATE project_keys SET version=version+1", [])?;
            c.execute(
                "UPDATE github_plans SET status='running' WHERE idempotency_key='B'",
                [],
            )?;
            operations::recover(c)?;
            assert!(c.query_row(
                "SELECT status='unknown' FROM github_plans WHERE idempotency_key='B'",
                [],
                |r| r.get::<_, bool>(0)
            )?);
            Ok(())
        })
        .await?;
    assert_eq!(
        decision(&app, &cookie, &changed["plan"], "approve").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn github_agent_scope_pause_and_cross_account() -> AppResult<()> {
    let token = "local-test-auth-opslink-123456";
    let hits = Arc::new(AtomicUsize::new(0));
    let url =
        spawn_mock_github_server(Arc::new(std::sync::RwLock::new(token.into())), hits.clone())
            .await;
    let _guard = lock_test_github_api_base(url).await;
    let (st, app, cookie) = operation_session().await?;
    let account = bind_fixture(&app, &cookie, token).await;
    let (s, key) = admin_post(
        &app,
        &cookie,
        "/api/v1/access-center/keys",
        json!({
 "name":"Scoped workflow","workspace_id":"personal","run_mode":"manual","days":1,
 "github_grants":[{"account_id":account,"permission_preset":"delete_approval","repo_allowlist":["kiran-test/ix-web"]}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let auth = key["token"].as_str().unwrap();
    let call = |v: Value| {
        http_json(
            &app,
            Method::POST,
            "/api/v1/client/tools/github_operation",
            None,
            Some(auth),
            Some(v),
        )
    };
    let mut req =
        json!({"account_id":account,"operation":"repos.get","owner":"kiran-test","repo":"ix-web"});
    assert_eq!(call(req.clone()).await.0, StatusCode::OK);
    for (field, value) in [
        ("account_id", "Sandbox"),
        ("account_id", "different"),
        ("repo", "unauthorized"),
        ("operation", "orgs.list"),
    ] {
        let mut bad = req.clone();
        bad[field] = json!(value);
        assert_eq!(call(bad).await.0, StatusCode::FORBIDDEN, "{field} {value}");
    }
    for target in ["/user/repos", "/orgs/example/repos", "/search/code"] {
        assert_eq!(
            http_json(
                &app,
                Method::POST,
                "/api/v1/client/tools/github_api_call",
                None,
                Some(auth),
                Some(json!({"account_id":account,"path":target}))
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    req["operation"] = json!("issues.create");
    req["body"] = json!({"title":"agent change"});
    req["idempotency_key"] = json!("withheld");
    let (s, _, pending) = call(req.clone()).await;
    assert_eq!(s, StatusCode::OK, "{}", pending["code"]);
    assert_eq!(pending["plan"]["status"], "pending");
    st.db
        .with_conn(move |c| {
            c.execute("UPDATE client_keys SET generation=generation+1", [])?;
            Ok(())
        })
        .await?;
    assert!(
        decision(&app, &cookie, &pending["plan"], "approve")
            .await
            .0
            .is_client_error()
    );
    let policy = format!("/api/v1/github/accounts/{account}/policy");
    let (s, _, _) = http_json(
        &app,
        Method::PUT,
        &policy,
        Some(&cookie),
        None,
        Some(json!({"revision":0,"paused":true,"operations":[],"branches":[]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(call(req).await.0, StatusCode::FORBIDDEN);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

// Opt in with OPSLINK_LIVE_TEST_REPOSITORY and its numeric ID. This test uses
// real GitHub endpoints via gh. A random loopback key isolates the in-memory
// OpsLink instance. gh retains its own credentials and returns real HTTP status
// and response bytes. No GitHub token is copied into the test or into OpsLink.
#[tokio::test]
#[ignore = "writes a work branch, files, issue, pull request and draft release to a dedicated private fixture"]
async fn github_live_private_sandbox() -> AppResult<()> {
    use std::io::Write;
    let repo = std::env::var("OPSLINK_LIVE_TEST_REPOSITORY").expect("dedicated private owner/test");
    let numeric_id = std::env::var("OPSLINK_LIVE_TEST_ID")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let (owner, name) = repo.split_once('/').unwrap();
    assert!(valid_github_segment(owner) && matches!(name, "test" | "opslink-sandbox"));
    let prefix = format!("/repos/{repo}");
    let marker = format!("fixture-{}", Uuid::new_v4().simple());
    let session = marker.clone();
    let cli = Router::new().fallback(any(
        move |method: Method, uri: axum::http::Uri, headers: HeaderMap, body: axum::body::Bytes| {
            let session = session.clone();
            let prefix = prefix.clone();
            async move {
                let uri = uri.to_string();
                let path = uri.split('?').next().unwrap();
                let sub = path.strip_prefix(&prefix).unwrap_or("!");
                let safe = match method {
                    Method::GET => sub.is_empty() || sub.starts_with('/'),
                    Method::POST => matches!(
                        sub,
                        "/git/refs"
                            | "/git/commits"
                            | "/git/trees"
                            | "/issues"
                            | "/pulls"
                            | "/releases"
                            | "/actions/workflows/opslink-test.yml/dispatches"
                    ),
                    Method::PATCH => sub.starts_with("/git/refs/heads/opslink-qa-"),
                    _ => false,
                };
                if !safe
                    || path.split('/').any(|p| matches!(p, "." | ".."))
                    || path.contains('%')
                    || headers.get("authorization").and_then(|s| s.to_str().ok())
                        != Some(&format!("Bearer {session}"))
                {
                    return StatusCode::FORBIDDEN.into_response();
                }
                tokio::task::spawn_blocking(move || {
                    use std::process::{Command, Stdio};
                    let mut cmd = Command::new("gh");
                    cmd.args([
                        "api",
                        "--hostname",
                        "github.com",
                        "--include",
                        "-X",
                        method.as_str(),
                        &uri,
                    ]);
                    if !body.is_empty() {
                        cmd.args(["--input", "-"]).stdin(Stdio::piped());
                    }
                    let mut proc = cmd
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    if let Some(mut stream) = proc.stdin.take() {
                        stream.write_all(&body).unwrap();
                    }
                    let output = proc.wait_with_output().unwrap();
                    let bytes = &output.stdout;
                    let Some(index) = bytes.windows(4).position(|s| s == b"\r\n\r\n") else {
                        return StatusCode::BAD_GATEWAY.into_response();
                    };
                    let header = String::from_utf8_lossy(&bytes[..index]);
                    let code = header
                        .split_ascii_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse::<StatusCode>()
                        .unwrap();
                    (code, bytes[index + 4..].to_vec()).into_response()
                })
                .await
                .unwrap()
            }
        },
    ));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _guard =
        lock_test_github_api_base(format!("http://{}", socket.local_addr().unwrap())).await;
    let server = tokio::spawn(async move {
        axum::serve(socket, cli).await.unwrap();
    });
    let (_st, app, cookie) = operation_session().await?;
    // Use the public account path, including its issuer and creation audit.
    // Only the local relay understands this random marker.
    let (status, saved) = admin_post(
        &app,
        &cookie,
        "/api/v1/github/accounts",
        json!({"label":"Sandbox","token":marker,"verify":false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let account = saved["account_id"].as_str().unwrap();
    let call = |op: &str, params: Value, body: Value| json!({"account_id":account,"operation":op,"owner":owner,"repo":name,"params":params,"body":body,"idempotency_key":Uuid::new_v4().to_string()});
    let meta = plan_post(&app, &cookie, call("repos.get", json!({}), Value::Null)).await;
    assert_eq!(meta["data"]["id"], numeric_id);
    assert_eq!(meta["data"]["private"], true);
    assert_eq!(meta["data"]["default_branch"], "main");
    let base = plan_post(
        &app,
        &cookie,
        call("branches.get", json!({"branch":"main"}), Value::Null),
    )
    .await;
    let sha = &base["data"]["commit"]["sha"];
    let verify = std::env::var("OPSLINK_LIVE_VERIFY_BRANCH").ok();
    let branch = verify
        .clone()
        .unwrap_or_else(|| format!("opslink-qa-{}", &Uuid::new_v4().simple().to_string()[..10]));
    assert!(branch.starts_with("opslink-qa-") && valid_github_segment(&branch));
    println!("QA branch {branch}, base {sha}");
    let writes = [
        call(
            "branches.create",
            json!({}),
            json!({"ref":format!("refs/heads/{branch}"),"sha":sha}),
        ),
        call(
            "commits.batch",
            json!({}),
            json!({"branch":branch,"base_sha":sha,"message":"Validate atomic OpsLink changes","files":[{"path":"demo/service.txt","content":"isolated\n"},{"path":"demo/health.txt","content":"ready\n"}]}),
        ),
        call(
            "issues.create",
            json!({}),
            json!({"title":format!("OpsLink smoke · {branch}"),"body":"Isolated test for GitHub approval and write tracking."}),
        ),
        call(
            "pulls.create",
            json!({}),
            json!({"title":format!("Test {branch}"),"head":branch,"base":"main","body":"Isolated two-file change for review only."}),
        ),
        call(
            "workflows.dispatch",
            json!({"workflow_id":"opslink-test.yml"}),
            json!({"ref":branch}),
        ),
        call(
            "releases.create",
            json!({}),
            json!({"tag_name":branch,"target_commitish":branch,"name":branch,"draft":true,"prerelease":true}),
        ),
    ];
    for req in writes.into_iter().filter(|_| verify.is_none()) {
        let name = &req["operation"];
        let res = plan_post(&app, &cookie, req.clone()).await;
        let plan = &res["plan"];
        assert_eq!(plan["status"], "pending");
        let (s, answer) = decision(&app, &cookie, plan, "approve").await;
        assert_eq!(
            s,
            StatusCode::OK,
            "{name}: code {} upstream {}",
            answer["code"],
            answer["details"]["upstream_status"]
        );
        assert_eq!(answer["status"], "success");
        println!(
            "{name}: upstream {} number {} ID {} sha {}",
            answer["meta"]["status"],
            answer["data"]["number"],
            answer["data"]["id"],
            answer["data"]["object"]["sha"]
        );
    }
    let file = plan_post(
        &app,
        &cookie,
        call(
            "contents.get",
            json!({"ref":branch,"path":"demo/health.txt"}),
            Value::Null,
        ),
    )
    .await;
    assert_eq!(file["data"]["content"], B64_STD.encode("ready\n"));
    let diff = plan_post(
        &app,
        &cookie,
        call(
            "compare.get",
            json!({"base":"main","head":branch}),
            Value::Null,
        ),
    )
    .await;
    assert_eq!(diff["data"]["files"].as_array().unwrap().len(), 2);
    if verify.is_some() {
        let current = plan_post(
            &app,
            &cookie,
            call("branches.get", json!({"branch":branch}), Value::Null),
        )
        .await;
        let batch = |target: &str, revision: &Value| {
            call(
                "commits.batch",
                json!({}),
                json!({"branch":target,"base_sha":revision,"message":"Preview only","files":[
                    {"path":"demo/health.txt","content":"updated\n"},{"path":"demo/more.txt","content":"new\n"}
                ]}),
            )
        };
        assert_eq!(
            admin_post(
                &app,
                &cookie,
                "/api/v1/github/operations",
                batch("main", sha)
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let review = plan_post(
            &app,
            &cookie,
            batch(&branch, &current["data"]["commit"]["sha"]),
        )
        .await;
        let files = &review["plan"]["preview"]["files"];
        assert_eq!(files[0]["before"], "ready\n");
        assert_eq!(files[0]["mode"], "100644");
        assert_eq!(files[1]["before"], Value::Null);
        assert_eq!(
            decision(&app, &cookie, &review["plan"], "cancel").await.1["status"],
            "cancelled"
        );
        let checks = [
            (
                "issues.list",
                json!({"state":"all"}),
                "title",
                format!("OpsLink smoke · {branch}"),
            ),
            (
                "pulls.list",
                json!({"state":"all"}),
                "title",
                format!("Test {branch}"),
            ),
            ("releases.list", json!({}), "name", branch.clone()),
        ];
        for (operation, params, attr, expected) in checks {
            let response = plan_post(&app, &cookie, call(operation, params, Value::Null)).await;
            assert!(
                response["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row[attr] == expected),
                "{operation}"
            );
        }
        let runs = plan_post(
            &app,
            &cookie,
            call("runs.list", json!({"branch":branch}), Value::Null),
        )
        .await;
        let runs = runs["data"]["workflow_runs"].as_array().unwrap();
        assert!(!runs.is_empty());
        for run in runs {
            assert_eq!(run["head_branch"], branch);
            println!(
                "Actions {} event {} result {}",
                run["id"], run["event"], run["conclusion"]
            );
        }
    }
    server.abort();
    Ok(())
}
