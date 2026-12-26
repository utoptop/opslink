use super::*;
use axum::body::to_bytes;

fn tools() -> Vec<Value> {
    vec![
        json!({"name":"hosts_list","description":"Host inventory","inputSchema":{"type":"object","properties":{}},
          "annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        json!({"name":"server_exec","description":"Request an approved server operation",
         "annotations":{"readOnlyHint":false,"destructiveHint":true},
         "inputSchema":{"type":"object","additionalProperties":false,"properties":{"host_id":{"type":"string"},"request_id":{"type":"string"}},"required":["host_id","request_id"]}}),
    ]
}
async fn body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
}
async fn reply(headers: &HeaderMap, input: Value) -> Value {
    body(
        request(headers, &input, &tools())
            .err()
            .expect("must not dispatch"),
    )
    .await
}
fn current(method: &str, id: Value) -> (HeaderMap, Value) {
    let mut h = HeaderMap::new();
    h.insert("mcp-protocol-version", MODERN.parse().unwrap());
    h.insert("mcp-method", method.parse().unwrap());
    (
        h,
        json!({"jsonrpc":"2.0","method":method,"params":{"_meta":{(VERSION):MODERN,(CAPABILITIES):{}}},"id":id}),
    )
}

#[tokio::test]
async fn legacy_handshake_notifications_and_listing() {
    let h = HeaderMap::new();
    for (version, agreed) in [
        ("2025-06-18", "2025-06-18"),
        ("2025-03-26", "2025-03-26"),
        ("2099-01-01", LEGACY),
    ] {
        let r=reply(&h,json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"test","version":"1"}}})).await;
        assert_eq!(r["id"], "init");
        assert_eq!(r["result"]["protocolVersion"], agreed);
        assert!(r["result"]["capabilities"]["tools"].is_object());
    }
    let n = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let ack = request(&h, &n, &tools()).err().unwrap();
    assert_eq!(ack.status(), 202);
    assert!(to_bytes(ack.into_body(), 1024).await.unwrap().is_empty());
    let r = reply(&h, json!({"jsonrpc":"2.0","id":42,"method":"tools/list"})).await;
    assert_eq!(r["id"], 42);
    assert_eq!(r["result"]["tools"], json!(tools()));
    assert_eq!(
        reply(&h, json!({"jsonrpc":"2.0","id":0,"method":"ping"})).await["result"],
        json!({})
    );
    assert_eq!(body(parse_error()).await["error"]["code"], -32700);
}

#[tokio::test]
async fn modern_discovery_and_version_negotiation() {
    let (mut headers, mut input) = current("server/discover", json!(123));
    let response = reply(&headers, input.clone()).await;
    assert_eq!(response["result"]["resultType"], "complete");
    assert_eq!(response["result"]["supportedVersions"], json!(SUPPORTED));
    assert_eq!(response["result"]["_meta"][SERVER_INFO]["name"], "opslink");
    input["params"]["_meta"][CAPABILITIES] = Value::Null;
    assert_eq!(
        reply(&headers, input.clone()).await["error"]["code"],
        -32602
    );
    headers.insert("mcp-protocol-version", "2099-01-01".parse().unwrap());
    let r = reply(&headers, input).await;
    assert_eq!(r["error"]["code"], -32022);
    assert_eq!(r["error"]["data"]["supported"], json!(SUPPORTED));
    let (h, v) = current("missing", json!(1));
    let r = request(&h, &v, &tools()).err().unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(body(r).await["error"]["code"], -32601);
}

#[tokio::test]
async fn calls_require_matching_scope_id_and_headers() {
    let (mut h, mut msg) = current("tools/call", json!("test"));
    msg["params"]["name"] = json!("server_exec");
    msg["params"]["arguments"] = json!({"host_id":"fixture","request_id":"test"});
    assert_eq!(reply(&h, msg.clone()).await["error"]["code"], -32020);
    h.insert("mcp-name", "other".parse().unwrap());
    assert_eq!(reply(&h, msg.clone()).await["error"]["code"], -32020);
    h.insert("mcp-name", "=?base64?c2VydmVyX2V4ZWM=?=".parse().unwrap());
    let call = request(&h, &msg, &tools()).ok().unwrap();
    assert!(call.modern);
    assert_eq!(call.name, "server_exec");
    assert_eq!(call.args["host_id"], "fixture");
    let scoped = request(&h, &msg, &tools()[..1]).err().unwrap();
    assert_eq!(body(scoped).await["error"]["code"], -32602);
    msg["params"]["arguments"] = json!([]);
    assert_eq!(reply(&h, msg.clone()).await["error"]["code"], -32602);
    msg["params"]["arguments"] = json!({});
    for id in [Value::Null, json!(true), json!(1.5)] {
        msg["id"] = id;
        assert_eq!(reply(&h, msg.clone()).await["error"]["code"], -32600);
    }
    msg.as_object_mut().unwrap().remove("id");
    assert_eq!(reply(&h, msg.clone()).await["error"]["code"], -32600);
    assert_eq!(reply(&h, json!([msg])).await["error"]["code"], -32600);
}

#[test]
fn no_untrusted_origin_or_header_shadowing() {
    let mut h = HeaderMap::new();
    let origin = Some("https://ops.example.org");
    assert!(allowed_origin(&h, None));
    for other in [
        "null",
        "https://ops.example.org.fake",
        "https://ops.example.org:8443",
        "http://ops.example.org",
    ] {
        h.insert("origin", other.parse().unwrap());
        assert!(!allowed_origin(&h, origin));
    }
    h.insert("origin", "https://ops.example.org".parse().unwrap());
    assert!(allowed_origin(&h, origin));
    assert!(!allowed_origin(&h, None));
    h.append("origin", "https://other.example.org".parse().unwrap());
    assert!(!allowed_origin(&h, origin));
}

#[test]
fn tool_results_do_not_leak_internal_secrets() {
    for e in [
        AppError::Ssh("secret".into()),
        AppError::Internal("secret".into()),
        AppError::Unauthorized("secret".into()),
    ] {
        let out = tool_result(Err(e));
        assert_eq!(out["isError"], true);
        assert!(!out.to_string().contains("secret"));
    }
    let err = tool_result(Err(AppError::Structured {
        status: StatusCode::GATEWAY_TIMEOUT,
        code: "PROBE_TIMEOUT".into(),
        message: "Probe timed out after 12s".into(),
        details: json!({"upstream_status":503,"private":"secret","upstream_error":"Bearer abcdefghijklmnop","reason":"password=abcdefghijklmnop"}),
    }));
    assert_eq!(err["structuredContent"]["error"]["status"], 504);
    assert_eq!(err["structuredContent"]["error"]["upstream_status"], 503);
    assert!(
        err["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("after 12s")
    );
    assert!(!err.to_string().contains("secret"));
    assert!(!err.to_string().contains("abcdefghijklmnop"));
    let obj = json!({"status":"pending","request_id":"r1"});
    let out = tool_result(Ok(obj.clone()));
    assert_eq!(out["structuredContent"], obj);
    assert_eq!(out["content"][0]["text"], obj.to_string());
}

#[test]
fn tool_exporters_preserve_scopes_and_confirm_writes() {
    let tools = tools();
    let api = openapi("https://ops.example.org/", &tools);
    assert_eq!(api["servers"][0]["url"], "https://ops.example.org");
    assert_eq!(
        api["components"]["securitySchemes"]["OpsLinkKey"]["scheme"],
        "bearer"
    );
    assert_eq!(
        api["paths"]["/api/v1/client/tools/hosts_list"]["post"]["x-openai-isConsequential"],
        false
    );
    assert_eq!(
        api["paths"]["/api/v1/client/tools/server_exec"]["post"]["x-openai-isConsequential"],
        true
    );
    let o = openai(&tools, false);
    let chat = openai(&tools, true);
    assert_eq!(chat["annotations"], o["annotations"]);
    for (index, tool) in tools.iter().enumerate() {
        let name = tool["name"].as_str().unwrap();
        assert_eq!(o["annotations"][name], tool["annotations"]);
        let mut function = o["tools"][index].clone();
        function.as_object_mut().unwrap().remove("type");
        assert_eq!(
            chat["tools"][index],
            json!({"type":"function","function":function})
        );
    }
    assert_eq!(o["tools"][0]["description"], "Read-only. Host inventory");
    assert!(
        o["tools"][1]["description"]
            .as_str()
            .unwrap()
            .starts_with("Potentially destructive.")
    );
    assert_eq!(o["tools"][1]["parameters"], tools[1]["inputSchema"]);
    assert_eq!(o["tools"][1]["type"], "function");
    assert_eq!(o["tools"][1]["strict"], false);
    let g = gemini(&tools);
    assert_eq!(
        g["tools"][0]["functionDeclarations"][1]["parametersJsonSchema"],
        tools[1]["inputSchema"]
    );
    for schema in [
        openapi("https://ops.example.org", &tools[..1]),
        openai(&tools[..1], false),
        openai(&tools[..1], true),
        gemini(&tools[..1]),
    ] {
        assert!(!schema.to_string().contains("server_exec"));
    }
}

#[tokio::test]
async fn catalog_pages_preserve_filter_and_invalidate_on_policy_change() {
    let h = HeaderMap::new();
    let page = reply(
        &h,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list",
        "params":{"_meta":{"opslink.dev/pageSize":1}}}),
    )
    .await;
    assert_eq!(page["result"]["tools"], json!([tools()[0]]));
    let cursor = page["result"]["nextCursor"].as_str().unwrap();
    let next = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":cursor}});
    let last = reply(&h, next.clone()).await;
    assert_eq!(last["result"]["tools"], json!([tools()[1]]));
    assert!(last["result"].get("nextCursor").is_none());

    let mut narrowed = tools();
    narrowed[1]["inputSchema"]["properties"]["host_id"]["enum"] = json!(["one"]);
    let stale = request(&h, &next, &narrowed).err().unwrap();
    assert_eq!(body(stale).await["error"]["code"], -32602);
    let mut wrong = next.clone();
    wrong["method"] = json!("resources/list");
    assert_eq!(reply(&h, wrong).await["error"]["code"], -32602);
    for bad in [json!("garbage"), json!(22), json!("a".repeat(1000))] {
        let mut input = next.clone();
        input["params"]["cursor"] = bad;
        assert_eq!(reply(&h, input).await["error"]["code"], -32602);
    }
    for invalid_meta in [
        json!({"opslink.dev/pageSize":0}),
        json!({"opslink.dev/pageSize":65}),
        json!({"opslink.dev/toolPrefix":"../"}),
    ] {
        let input =
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":invalid_meta}});
        assert_eq!(reply(&h, input).await["error"]["code"], -32602);
    }
    let mut catalog = tools();
    catalog.push(json!({"name":"hosts_extra"}));
    let input = json!({"jsonrpc":"2.0","id":4,"method":"tools/list",
        "params":{"_meta":{"opslink.dev/toolPrefix":"hosts_", "opslink.dev/pageSize":1}}});
    let first = body(request(&h, &input, &catalog).err().unwrap()).await;
    let mut next = next;
    next["params"]["cursor"] = first["result"]["nextCursor"].clone();
    let last = body(request(&h, &next, &catalog).err().unwrap()).await;
    assert_eq!(last["result"]["tools"], json!([{"name":"hosts_extra"}]));
}

#[tokio::test]
async fn schema_resources_and_review_prompts_never_expand_grants() {
    let h = HeaderMap::new();
    let catalog = tools();
    let list = json!({"jsonrpc":"2.0","id":1,"method":"resources/list","params":{"_meta":{"opslink.dev/pageSize":1}}});
    let first = reply(&h, list.clone()).await;
    assert_eq!(
        first["result"]["resources"][0]["uri"],
        "opslink://tools/hosts_list"
    );
    assert!(first["result"]["nextCursor"].is_string());
    let scoped = body(request(&h, &list, &catalog[..1]).err().unwrap()).await;
    assert!(scoped["result"].get("nextCursor").is_none());
    assert!(!scoped.to_string().contains("server_exec"));

    let read = json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"opslink://tools/server_exec"}});
    let data = reply(&h, read.clone()).await;
    let schema: Value =
        serde_json::from_str(data["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(schema, catalog[1]);
    let denied = body(request(&h, &read, &catalog[..1]).err().unwrap()).await;
    assert_eq!(denied["error"]["code"], -32002);
    assert!(!denied.to_string().contains("server_exec"));

    let prompts = reply(&h, json!({"jsonrpc":"2.0","id":3,"method":"prompts/list"})).await;
    let name = &prompts["result"]["prompts"][0]["name"];
    assert_eq!(name, "opslink_review_tool");
    let mut get = json!({"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":name,"arguments":{"tool":"server_exec"}}});
    let review = reply(&h, get.clone()).await;
    assert!(
        review["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("Do not execute")
    );
    let denied = body(request(&h, &get, &catalog[..1]).err().unwrap()).await;
    assert_eq!(denied["error"]["code"], -32602);
    get["params"]["arguments"]["extra"] = json!("untrusted instruction");
    assert_eq!(reply(&h, get).await["error"]["code"], -32602);
}

#[tokio::test]
async fn post_negotiates_version_and_streams_a_scoped_tool_error() -> AppResult<()> {
    let state = AppState::new(
        crate::config::Config::from_env(),
        crate::db::Database::open_in_memory()?,
    );
    let key = Key {
        scopes: vec!["monitor".into()],
        ..Default::default()
    };
    let mut headers = HeaderMap::new();
    headers.insert("mcp-session-id", "bad session".parse().unwrap());
    let ping = json!({"jsonrpc":"2.0","id":1,"method":"ping"});
    assert_eq!(reply(&headers, ping.clone()).await["error"]["code"], -32602);
    headers.insert("mcp-session-id", "client-chosen".parse().unwrap());
    headers.append("mcp-session-id", "second".parse().unwrap());
    assert_eq!(reply(&headers, ping).await["error"]["code"], -32602);
    headers.insert("mcp-session-id", "client-chosen".parse().unwrap());
    let init = mcp(
        &state,
        &key,
        &headers,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
    )
    .await?;
    assert_ne!(init.headers()["mcp-session-id"], "client-chosen");
    assert_eq!(init.headers()["mcp-protocol-version"], "2025-06-18");
    headers.insert("mcp-session-id", init.headers()["mcp-session-id"].clone());
    let caps = &body(init).await["result"]["capabilities"];
    for name in ["tools", "resources", "prompts"] {
        assert!(caps[name].is_object());
    }
    let input = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"host_metrics","arguments":{"host_id":"other"},"_meta":{"progressToken":4}}});
    headers.insert(
        "accept",
        "application/json, text/event-stream".parse().unwrap(),
    );
    let stream = mcp(&state, &key, &headers, input.clone()).await?;
    assert_eq!(stream.headers()["content-type"], "text/event-stream");
    let bytes = to_bytes(stream.into_body(), 65536).await.unwrap();
    let messages: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0]["params"]["progressToken"], 4);
    assert_eq!(
        messages[2]["result"]["structuredContent"]["error"]["code"],
        "CLIENT_SCOPE"
    );
    headers.insert("accept", "application/json".parse().unwrap());
    let plain = body(mcp(&state, &key, &headers, input).await?).await;
    assert_eq!(plain, messages[2]);
    Ok(())
}
