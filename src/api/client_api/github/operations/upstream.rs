//! The only outbound hosts are api.github.com, uploads.github.com and a
//! short-lived, validated GitHub Actions download location. Never log URLs
//! containing query credentials and never forward the GitHub bearer on redirect.
use super::*;
use spec::{file_path, scalar};
use tasks::Binding;

use std::collections::HashSet;

fn failure(status: u16, reset: Option<i64>) -> AppError {
    let (code, msg) = match status {
        401 => (
            "GITHUB_AUTH",
            "GitHub rejected the credential. Reauthorize this account",
        ),
        403 => (
            "GITHUB_FORBIDDEN",
            "GitHub denied this operation. Check installation permissions, organization policy and rate limits",
        ),
        404 => (
            "GITHUB_NOT_FOUND",
            "Resource not found, not shared with the credential, or feature unavailable",
        ),
        409 | 412 => (
            "GITHUB_CONFLICT",
            "GitHub target changed or conflicts with this request",
        ),
        422 => (
            "GITHUB_INVALID",
            "GitHub rejected the submitted fields or repository policy",
        ),
        429 => ("GITHUB_LIMIT", "GitHub API rate limit reached"),
        _ => (
            "GITHUB_UPSTREAM_ERROR",
            "GitHub did not complete the requested operation",
        ),
    };
    AppError::Structured {
        status: match status {
            401 | 403 => StatusCode::FORBIDDEN,
            404 => StatusCode::NOT_FOUND,
            409 | 412 => StatusCode::CONFLICT,
            422 => StatusCode::UNPROCESSABLE_ENTITY,
            429 => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::BAD_GATEWAY,
        },
        code: code.into(),
        message: msg.into(),
        details: json!({"upstream_status":status,"rate_limit_reset":reset}),
    }
}

fn decode(result: GithubHttpResult, token: &str) -> AppResult<(Value, Value)> {
    let status = result.status;
    if !result.ok {
        let code = if status == 403 && result.rate_limit_remaining == Some(0) {
            429
        } else {
            status
        };
        return Err(failure(code, result.rate_limit_reset));
    }
    if result.truncated_read {
        return Err(AppError::Structured {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "GITHUB_RESPONSE_LIMIT".into(),
            message: "GitHub response too large. Reduce per_page or request one file".into(),
            details: Value::Null,
        });
    }
    let data = if result.body_raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&result.body_raw)
            .map_err(|_| AppError::Upstream("Invalid GitHub response".into()))?
    };
    Ok((
        sanitize_json(data, token),
        json!({"status":status,"rate_limit_remaining":result.rate_limit_remaining,"rate_limit_reset":result.rate_limit_reset,"has_more":result.has_more,"untrusted":true}),
    ))
}
pub(super) async fn fetch(path: &str, query: &[(String, String)], token: &str) -> AppResult<Value> {
    Ok(decode(
        raw_github_request(HttpMethod::GET, path, query, None, token).await?,
        token,
    )?
    .0)
}
pub(super) fn success(data: Value, mut meta: Value, trace: &str) -> Value {
    meta["trace_id"] = json!(trace);
    json!({"data":data,"meta":meta,"untrusted":true})
}
async fn logs(path: &str, token: &str, trace: &str) -> AppResult<Value> {
    let http = http_client()?;
    let response = http
        .get(format!("{}{path}", api_base()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| failure(502, None))?;
    if response.status() != StatusCode::FOUND {
        return Err(failure(response.status().as_u16(), None));
    }
    let url = response
        .headers()
        .get("Location")
        .and_then(|s| s.to_str().ok())
        .and_then(|s| url::Url::parse(s).ok())
        .ok_or_else(|| failure(502, None))?;
    let host = url.host_str().unwrap_or_default();
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || ![
            ".blob.core.windows.net",
            ".actions.githubusercontent.com",
            ".githubusercontent.com",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
    {
        return Err(deny_policy("Untrusted log download origin"));
    }
    let mut stream = http.get(url).send().await.map_err(|_| failure(502, None))?;
    if !stream.status().is_success() {
        return Err(failure(stream.status().as_u16(), None));
    }
    let mut out = Vec::new();
    let mut truncated = false;
    while let Some(bytes) = stream.chunk().await.map_err(|_| failure(502, None))? {
        let take = bytes.len().min(MAX_RETURN_BYTES - out.len());
        out.extend_from_slice(&bytes[..take]);
        if take < bytes.len() {
            truncated = true;
            break;
        }
    }
    let body = sanitize_str(&String::from_utf8_lossy(&out), token);
    Ok(success(
        json!(body),
        json!({"status":200,"untrusted":true,"truncated":truncated}),
        trace,
    ))
}

pub(super) async fn read(
    spec: &Spec,
    path: &str,
    query: &[(String, String)],
    input: &Input,
    grant: Option<&GithubGrantRow>,
    token: &str,
    trace: &str,
) -> AppResult<Value> {
    if spec.name == "jobs.logs" {
        return logs(path, token, trace).await;
    }
    let (mut data, mut meta) = decode(
        raw_github_request(HttpMethod::GET, path, query, None, token).await?,
        token,
    )?;
    if spec.name == "repos.list" {
        if input.account_id.starts_with("app-") {
            data = data["repositories"].take();
        }
        let list = data.as_array_mut().ok_or_else(|| failure(502, None))?;
        let visibility = input
            .params
            .get("visibility")
            .and_then(Value::as_str)
            .unwrap_or("all");
        list.retain(|r| {
            let owner = val(&r["owner"], "login");
            (input.owner.is_empty() || owner.eq_ignore_ascii_case(&input.owner))
                && grant.is_none_or(|g| repo_allowed(&g.repo_allowlist, &owner, &val(r, "name")))
                && match visibility {
                    "public" => r["private"] == false,
                    "private" => r["private"] == true,
                    _ => true,
                }
        });
        // Avoid propagating dozens of expandable API URL templates per result.
        for r in list {
            if let Some(m) = r.as_object_mut() {
                m.retain(|k, _| {
                    !k.ends_with("_url")
                        || matches!(k.as_str(), "html_url" | "clone_url" | "ssh_url")
                });
            }
        }
    }
    if spec.name == "code.search" {
        let full = format!("{}/{}", input.owner, input.repo);
        let items = data["items"]
            .as_array_mut()
            .ok_or_else(|| failure(502, None))?;
        items.retain(|v| val(&v["repository"], "full_name").eq_ignore_ascii_case(&full));
        for v in items {
            v["repository"] = json!({"full_name":full});
        }
    }
    if spec.name == "contents.get" && data["encoding"] == "base64" {
        if let Some(encoded) = data["content"].as_str() {
            let bytes = B64_STD
                .decode(encoded.replace(['\n', '\r'], ""))
                .map_err(|_| failure(502, None))?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| bad("Binary files are not exposed in the source viewer"))?;
            let clean = sanitize_str(text, token);
            if clean != text {
                data["redacted"] = json!(true);
            }
            data["content"] = json!(B64_STD.encode(clean.as_bytes()));
        }
    }
    if data.to_string().len() > 192 * 1024 {
        return Err(AppError::Structured {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "GITHUB_RESPONSE_LIMIT".into(),
            message: "Reduce per_page or request a smaller file".into(),
            details: Value::Null,
        });
    }
    meta["page"] = json!(input.page);
    meta["per_page"] = json!(input.per_page);
    Ok(success(data, meta, trace))
}
fn ensure_no_secret(value: &Value) -> AppResult<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.to_lowercase().as_str(),
                    "password"
                        | "authorization"
                        | "secret"
                        | "private_key"
                        | "token"
                        | "access_token"
                        | "client_secret"
                ) {
                    return Err(bad("Credentials may not be included in GitHub changes"));
                }
                ensure_no_secret(v)?;
            }
        }
        Value::String(s) if redact_sensitive(s) != *s => {
            return Err(bad("Remove sensitive content from GitHub changes"));
        }
        Value::Array(a) => {
            for v in a {
                ensure_no_secret(v)?
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_files(body: &Value) -> AppResult<&Vec<Value>> {
    let files = body["files"]
        .as_array()
        .filter(|files| (1..=12).contains(&files.len()))
        .ok_or_else(|| bad("Provide 1–12 text files"))?;
    let mut names = HashSet::new();
    for file in files {
        let path = val(file, "path");
        file_path(&path)?;
        if !names.insert(path.clone())
            || path.to_lowercase().starts_with(".github/workflows/")
            || !file["content"].is_string()
            || file.as_object().is_none_or(|v| v.len() != 2)
        {
            return Err(bad("Invalid, duplicate or protected file"));
        }
    }
    if val(body, "message").trim().is_empty() || !sha(&val(body, "base_sha")) {
        return Err(bad("A commit message and base SHA are required"));
    }
    Ok(files)
}

async fn review_file(base: &str, path: &str, head: &str, token: &str) -> AppResult<Value> {
    let path = file_path(path)?;
    if path.to_lowercase().starts_with(".github/workflows/") {
        return Err(deny_policy(
            "Workflow files require dedicated repository administration",
        ));
    }
    let r = raw_github_request(
        HttpMethod::GET,
        &format!("{base}/contents/{path}"),
        &[("ref".into(), head.into())],
        None,
        token,
    )
    .await?;
    if r.status == 404 {
        return Ok(Value::Null);
    }
    let (file, _) = decode(r, token)?;
    if file["type"] != "file" || file["encoding"] != "base64" {
        return Err(bad("Only ordinary text files can be reviewed"));
    }
    let bytes = B64_STD
        .decode(val(&file, "content").replace(['\n', '\r'], ""))
        .map_err(|_| bad("Invalid upstream file"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("Cannot preview binary file"))?;
    if text.len() > 32768 {
        return Err(bad("File exceeds review limit"));
    }
    if sanitize_str(text, token) != text {
        return Err(deny_policy(
            "Cannot approve an incomplete diff containing redactions",
        ));
    }
    Ok(json!({"sha":file["sha"],"text":text}))
}

// Contents responses do not carry Git modes. Look up the approved tree
// before changing existing files, so scripts stay executable and symlinks or
// submodules cannot be silently replaced. Do not use truncated trees.
async fn batch_modes(base: &str, head: &str, token: &str) -> AppResult<BTreeMap<String, String>> {
    let tree = fetch(
        &format!("{base}/git/trees/{head}"),
        &[("recursive".into(), "1".into())],
        token,
    )
    .await?;
    if tree["truncated"] != false {
        return Err(bad("Repository tree exceeds the batch review limit"));
    }
    let mut modes = BTreeMap::new();
    for file in tree["tree"].as_array().ok_or_else(stale)? {
        modes.insert(val(file, "path"), val(file, "mode"));
    }
    Ok(modes)
}

async fn checked_head(base: &str, branch: &str, token: &str) -> AppResult<String> {
    if !safe_ref(branch)
        || matches!(
            branch.to_lowercase().as_str(),
            "main" | "master" | "production" | "prod" | "release"
        )
    {
        return Err(deny_policy("Use a dedicated work branch and pull request"));
    }
    let br = fetch(&format!("{base}/branches/{}", encode(branch)), &[], token).await?;
    let head = val(&br["commit"], "sha");
    if br["protected"] != false || !sha(&head) || br["name"] != branch {
        return Err(deny_policy("Unknown or protected work branch"));
    }
    Ok(head)
}

async fn green_ci(base: &str, head: &str, token: &str) -> AppResult<Value> {
    let checks = fetch(
        &format!("{base}/commits/{head}/check-runs"),
        &[("per_page".into(), "100".into())],
        token,
    )
    .await?;
    crate::api::projects::checks::summarize(&checks, head)?;
    let rows = checks["check_runs"].as_array().ok_or_else(stale)?;
    Ok(json!(rows.iter().map(|v| &v["id"]).collect::<Vec<_>>()))
}

pub(super) async fn preflight(st: &AppState, spec: &Spec, i: &Input, path: &str, token: &str) -> AppResult<Value> {
    let b = i.body.as_ref().unwrap_or(&Value::Null);
    ensure_no_secret(b)?;
    let allowed: &[&str] = match spec.name {
        "branches.create" | "tags.create" => &["ref", "sha"],
        "contents.delete" => &["message", "sha", "branch"],
        "contents.put" => &["message", "content", "sha", "branch"],
        "commits.batch" => &["branch", "base_sha", "message", "files"],
        "pulls.merge" => &["sha", "merge_method", "commit_title", "commit_message"],
        "assets.upload" => &["name", "content"],
        _ => &[],
    };
    if !allowed.is_empty()
        && b.as_object()
            .is_none_or(|map| map.keys().any(|k| !allowed.contains(&k.as_str())))
    {
        return Err(bad("Unsupported or missing GitHub write fields"));
    }
    if matches!(spec.name, "branches.create" | "tags.create") {
        let prefix = if spec.name == "branches.create" {
            "refs/heads/"
        } else {
            "refs/tags/"
        };
        if !val(b, "ref").strip_prefix(prefix).is_some_and(safe_ref) || !sha(&val(b, "sha")) {
            return Err(bad("Expected a valid ref and full commit SHA"));
        }
    }
    if spec.name.starts_with("hooks.")
        && let Some(raw) = b["config"]["url"].as_str()
    {
        let url = url::Url::parse(raw).map_err(|_| bad("Invalid webhook URL"))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url
                .domain()
                .is_none_or(|h| !h.contains('.') || h.ends_with(".local"))
        {
            return Err(bad("Use an HTTPS webhook URL without credentials"));
        }
    }
    if spec.name == "assets.upload" {
        asset(b)?;
    }
    if creates_repo(spec.name) && i.account_id.starts_with("app-") {
        let input=i.clone();
        let target=st.db.with_conn(move|c| creation_target(c,&input)).await?.ok_or_else(denied)?;
        return Ok(json!({"target":path,"installation_owner":target}));
    }
    if !spec.path.starts_with("/repos/") {
        return Ok(json!({"target":path}));
    }
    let base = format!("/repos/{}/{}", i.owner, i.repo);
    let repo = fetch(&base, &[], token).await?;
    if repo["id"].as_u64().is_none()
        || !val(&repo, "full_name").eq_ignore_ascii_case(&format!("{}/{}", i.owner, i.repo))
    {
        return Err(stale());
    }
    let default = val(&repo, "default_branch");
    let mut preview = json!({"repository_id":repo["id"],"default_branch":default,"permissions":repo["permissions"],"archived":repo["archived"],"visibility":repo["visibility"]});
    if matches!(
        spec.name,
        "contents.put" | "contents.delete" | "commits.batch" | "branches.delete"
    ) {
        let branch = if spec.name == "branches.delete" {
            scalar(&i.params["branch"])?
        } else {
            val(b, "branch")
        };
        if default.is_empty() || default == branch {
            return Err(deny_policy(
                "Use a work branch; direct default-branch writes are blocked",
            ));
        }
        let head = checked_head(&base, &branch, token).await?;
        preview["head"] = json!(head);
        preview["branch"] = json!(branch);
        if spec.name == "commits.batch" {
            let files = validate_files(b)?;
            if b["base_sha"] != head {
                return Err(stale());
            }
            let mut changes = vec![];
            let modes = batch_modes(&base, &head, token).await?;
            for file in files {
                let path = val(file, "path");
                let mode = modes.get(&path).map(String::as_str);
                if !matches!(mode, None | Some("100644" | "100755")) {
                    return Err(deny_policy("Only regular files are allowed"));
                }
                let old = review_file(&base, &path, &head, token).await?;
                if mode.is_some() == old.is_null() {
                    return Err(stale());
                }
                changes.push(json!({"path":file["path"],"mode":mode.unwrap_or("100644"),"before":old["text"],"after":file["content"]}));
            }
            preview["files"] = json!(changes);
        } else if spec.name.starts_with("contents.") {
            let name = scalar(&i.params["path"])?;
            let old = review_file(&base, &name, &head, token).await?;
            if old["sha"] != b["sha"] || (old.is_null() && spec.name == "contents.delete") {
                return Err(stale());
            }
            let next = if spec.name == "contents.put" {
                let bytes = B64_STD
                    .decode(
                        b["content"]
                            .as_str()
                            .ok_or_else(|| bad("Missing content"))?,
                    )
                    .map_err(|_| bad("Expected base64 content"))?;
                let value = json!(
                    std::str::from_utf8(&bytes)
                        .map_err(|_| bad("Only text changes are supported"))?
                );
                ensure_no_secret(&value)?;
                value
            } else {
                Value::Null
            };
            preview["files"] = json!([{"path":name,"before":old["text"],"after":next}])
        }
    }
    if spec.name == "pulls.merge" {
        let pr = fetch(path.trim_end_matches("/merge"), &[], token).await?;
        let head = val(b, "sha");
        if !sha(&head)
            || pr["head"]["sha"] != head
            || pr["mergeable"] != true
            || pr["draft"] != false
            || pr["state"] != "open"
            || pr["mergeable_state"] != "clean"
        {
            return Err(stale());
        }
        preview["head"] = json!(head);
        preview["base"] = pr["base"]["sha"].clone();
        preview["checks"] = green_ci(&base, &head, token).await?;
    }
    if spec.name == "workflows.dispatch" {
        let reference = val(b, "ref");
        if !safe_ref(&reference) {
            return Err(bad("Workflow ref is required"));
        }
        let head = fetch(
            &format!("{base}/commits/{}", encode(&reference)),
            &[],
            token,
        )
        .await?;
        if !sha(&val(&head, "sha")) {
            return Err(stale());
        }
        preview["head"] = head["sha"].clone();
    }
    if preview.to_string().len() > 100 * 1024 {
        return Err(bad("Change too large to review. Split this batch"));
    }
    Ok(preview)
}

fn asset(body: &Value) -> AppResult<(String, Vec<u8>)> {
    let name = val(body, "name");
    let data = B64_STD
        .decode(val(body, "content"))
        .map_err(|_| bad("Asset requires base64 content"))?;
    if !valid_github_segment(&name) || data.is_empty() || data.len() > 32768 {
        return Err(bad("Expected a file name and 1–32768 bytes of content"));
    }
    Ok((name, data))
}

pub(super) async fn send(
    method: HttpMethod,
    path: &str,
    body: Option<&Value>,
    token: &str,
) -> AppResult<(Value, Value)> {
    decode(
        raw_github_request(method, path, &[], body, token).await?,
        token,
    )
}

async fn boundary(st: &AppState, b: &Binding, epoch: &str) -> AppResult<()> {
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(AppError::VaultLocked);
    }
    let b = b.clone();
    st.db.with_conn(move |c| b.verify(c)).await
}

pub(super) async fn execute(
    st: &AppState,
    b: &Binding,
    epoch: &str,
    path: &str,
    token: &str,
    trace: &str,
) -> AppResult<Value> {
    let spec = get_spec(&b.input.operation)?;
    let body = b.input.body.as_ref().unwrap_or(&Value::Null);
    let base = format!("/repos/{}/{}", b.input.owner, b.input.repo);
    boundary(st, b, epoch).await?;
    let (data, meta) = match spec.name {
        "commits.batch" => {
            let files = validate_files(body)?;
            let head = val(body, "base_sha");
            let branch = val(body, "branch");
            let parent = fetch(&format!("{base}/git/commits/{head}"), &[], token).await?;
            if !sha(&val(&parent["tree"], "sha")) {
                return Err(stale());
            }
            let files = files
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let mode = &b.snapshot["files"][i]["mode"];
                    json!({"path":f["path"],"mode":mode,"type":"blob","content":f["content"]})
                })
                .collect::<Vec<_>>();
            boundary(st, b, epoch).await?;
            let tree = send(
                HttpMethod::POST,
                path,
                Some(&json!({"base_tree":parent["tree"]["sha"],"tree":files})),
                token,
            )
            .await?
            .0;
            if !sha(&val(&tree, "sha")) {
                return Err(stale());
            }
            boundary(st, b, epoch).await?;
            let commit = send(
                HttpMethod::POST,
                &format!("{base}/git/commits"),
                Some(&json!({"message":body["message"],"tree":tree["sha"],"parents":[head]})),
                token,
            )
            .await?
            .0;
            if !sha(&val(&commit, "sha")) || checked_head(&base, &branch, token).await? != head {
                return Err(stale());
            }
            boundary(st, b, epoch).await?;
            send(
                HttpMethod::PATCH,
                &format!("{base}/git/refs/heads/{}", encode(&branch)),
                Some(&json!({"sha":commit["sha"],"force":false})),
                token,
            )
            .await?
        }
        "assets.upload" => {
            let (name, bytes) = asset(body)?;
            let r = http_client()?
                .post(format!("https://uploads.github.com{path}"))
                .query(&[("name", name)])
                .bearer_auth(token)
                .header("Content-Type", "application/octet-stream")
                .body(bytes)
                .send()
                .await
                .map_err(|_| failure(502, None))?;
            if r.status() != StatusCode::CREATED {
                return Err(failure(r.status().as_u16(), None));
            }
            (
                json!({"uploaded":true}),
                json!({"status":201,"untrusted":true}),
            )
        }
        _ => {
            send(
                HttpMethod::from_bytes(spec.method.as_bytes())
                    .map_err(|_| bad("Invalid operation"))?,
                path,
                b.input.body.as_ref(),
                token,
            )
            .await?
        }
    };
    if spec.name == "pulls.merge" && data["merged"] != true {
        return Err(AppError::Conflict(
            "GitHub declined to merge this pull request".into(),
        ));
    }
    Ok(success(data, meta, trace))
}
