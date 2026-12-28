//! Compose deployments require complete commit-level evidence. Never follow
//! a check-run details URL, trust a workflow badge, or use the mutable branch.
use super::*;

pub(super) async fn review(
    repo: &str,
    revision: &str,
    credential: Option<&Credential>,
) -> AppResult<Value> {
    if !revision_ok(revision) {
        return Err(stale());
    }
    let request = api_get(
        &client()?,
        repo,
        &format!("commits/{revision}/check-runs"),
        credential,
    );
    read(request, revision).await
}

async fn read(request: reqwest::RequestBuilder, revision: &str) -> AppResult<Value> {
    let response = request
        .query(&[("filter", "latest"), ("per_page", "100")])
        .header("X-GitHub-Api-Version", "2022-11-28")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|_| network())?;
    if !response.status().is_success() {
        return Err(AppError::Upstream(format!(
            "无法读取 GitHub 检查（HTTP {}），请确认 Checks 读取权限和限额",
            response.status().as_u16()
        )));
    }
    // A partial or changing result is not sufficient to authorize deployment.
    if response
        .headers()
        .get_all("link")
        .iter()
        .any(|v| v.to_str().map_or(true, |s| s.contains("rel=\"next\"")))
    {
        return Err(bad("GitHub 检查超过单次验证上限，无法确认全部结果"));
    }
    summarize(&read_json(response).await?, revision)
}

pub(in crate::api) fn summarize(data: &Value, revision: &str) -> AppResult<Value> {
    let runs = data["check_runs"]
        .as_array()
        .filter(|runs| {
            (1..=100).contains(&runs.len())
                && data["total_count"].as_u64() == Some(runs.len() as u64)
        })
        .ok_or_else(|| bad("目标提交缺少完整的 GitHub CI 与安全检查记录"))?;
    let mut ids = std::collections::HashSet::new();
    let mut security = 0;
    let mut ci = 0;
    for run in runs {
        let id = run["id"].as_u64().filter(|n| *n > 0).ok_or_else(stale)?;
        if !ids.insert(id)
            || run["head_sha"] != revision
            || run["status"] != "completed"
            || run["conclusion"] != "success"
        {
            return Err(bad(
                "目标提交存在失败、跳过或未完成的 GitHub 检查，已阻止部署",
            ));
        }
        let name = run["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(stale)?;
        // Only GitHub's own Actions runner can satisfy the minimum evidence.
        // Other apps can still block the deployment with an unsuccessful check.
        if run["app"]["id"] != 15368 || run["app"]["slug"] != "github-actions" {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let words = lower.split(|c: char| !c.is_ascii_alphanumeric());
        if words.clone().any(|w| {
            matches!(
                w,
                "security"
                    | "sast"
                    | "codeql"
                    | "trivy"
                    | "semgrep"
                    | "vulnerability"
                    | "vulnerabilities"
                    | "audit"
                    | "gitleaks"
                    | "grype"
            )
        }) || name.contains("安全扫描")
            || name.contains("漏洞扫描")
        {
            security += 1;
        } else if words.into_iter().any(|w| {
            matches!(
                w,
                "ci" | "test" | "tests" | "build" | "lint" | "check" | "checks" | "typecheck"
            )
        }) || name.contains("测试")
            || name.contains("构建")
        {
            ci += 1;
        }
    }
    if ci == 0 || security == 0 {
        return Err(bad(
            "目标提交必须通过 GitHub Actions 的 CI 和安全扫描两类独立检查",
        ));
    }
    Ok(json!({"total":runs.len(),"ci":ci,"security":security,"sha":revision}))
}

#[cfg(test)]
mod tests {
    use super::*;
    const REV: &str = "1234567890abcdef1234567890abcdef12345678";
    fn sample() -> Value {
        let run = |id: i64, name: &str| {
            json!({"id":id,"name":name,"head_sha":REV,
            "status":"completed","conclusion":"success","app":{"id":15368,"slug":"github-actions"}})
        };
        json!({"total_count":2,"check_runs":[run(1,"Rust Unit & Integration Tests"),run(2,"Dependency vulnerability scan")]})
    }
    #[test]
    fn compose_checks_require_complete_matching_sha_ci_and_security() {
        assert_eq!(summarize(&sample(), REV).unwrap()["security"], 1);
        for (path, value) in [
            ("/check_runs/0/head_sha", json!("0".repeat(40))),
            ("/check_runs/1/app/id", json!(23)),
            ("/check_runs/0/name", json!("security")),
            ("/check_runs/1/name", json!("lint")),
            ("/check_runs/0/conclusion", json!("failure")),
            ("/check_runs/0/conclusion", json!("skipped")),
            ("/check_runs/1/status", json!("in_progress")),
            ("/check_runs/1/id", json!(1)),
            ("/total_count", json!(3)),
        ] {
            let mut input = sample();
            *input.pointer_mut(path).unwrap() = value;
            assert!(summarize(&input, REV).is_err(), "{path}");
        }
        assert!(summarize(&json!({"total_count":0,"check_runs":[]}), REV).is_err());
    }

    #[tokio::test]
    async fn pinned_checks_fail_closed_when_provider_denies_or_a_new_run_is_pending() {
        let runs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let router = Router::new().route(
            &format!("/repos/org/repo/commits/{REV}/check-runs"),
            get(move |uri: axum::http::Uri| async move {
                use axum::http::StatusCode;
                assert_eq!(uri.query(), Some("filter=latest&per_page=100"));
                let mut data = sample();
                match runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                    0 => (StatusCode::OK, Json(data)),
                    1 => {
                        data["check_runs"][1]["status"] = json!("queued");
                        (StatusCode::OK, Json(data))
                    }
                    _ => (StatusCode::FORBIDDEN, Json(data)),
                }
            }),
        );
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/repos/org/repo/commits/{REV}/check-runs",
            sock.local_addr().unwrap()
        );
        let server = tokio::spawn(async move { axum::serve(sock, router).await.unwrap() });
        let http = Client::builder().no_proxy().build().unwrap();
        assert!(read(http.get(&url), REV).await.is_ok());
        assert!(read(http.get(&url), REV).await.is_err());
        assert!(read(http.get(&url), REV).await.is_err());
        server.abort();
    }
}
