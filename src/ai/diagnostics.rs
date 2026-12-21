//! Fixed remote Python templates. Only structured data travels on stdin.
use super::tools::{ToolExecutionOutcome, ToolSpec};
use crate::{
    error::{AppError, AppResult},
    monitor::docker::validate_container_id,
    ssh::ManagedSshSession,
    state::AppState,
};
use russh::ChannelMsg;
use serde_json::{Value, json};
use std::{sync::LazyLock, time::Duration};
use tokio::sync::Semaphore;

static SAMPLES: Semaphore = Semaphore::const_new(2);
pub const NAMES: &[&str] = &[
    "get_container_metric_history",
    "get_container_processes",
    "get_container_metrics",
    "get_container_health",
    "get_container_resource_limits",
    "get_container_cgroup_stats",
    "inspect_container_safe",
    "get_top_memory_processes",
    "get_memory_pressure",
    "get_process_memory",
    "get_process_smaps_rollup",
    "get_cgroup_memory",
    "get_haproxy_info",
    "get_haproxy_memory",
    "get_haproxy_reload_status",
    "sample_haproxy_metrics",
    "get_haproxy_stats",
    "get_haproxy_activity",
    "get_haproxy_pools",
    "get_haproxy_connection_summary",
    "get_haproxy_config_summary",
    "validate_haproxy_config",
    "sample_host_metrics",
    "sample_container_metrics",
    "sample_process_metrics",
];
pub const CORE_READONLY_NAMES: &[&str] = &[
    "get_container_metric_history",
    "sample_container_metrics",
];
pub fn enabled() -> bool {
    crate::config::value("OPSLINK_DIAGNOSTICS").is_ok_and(|s| matches!(s.as_str(), "true" | "1"))
}
pub fn core_readonly_specs() -> Vec<ToolSpec> {
    CORE_READONLY_NAMES.iter().copied().map(spec).collect()
}
pub fn specs() -> Vec<ToolSpec> {
    if !enabled() {
        return vec![];
    }
    NAMES.iter().copied().map(spec).collect()
}
fn spec(name: &'static str) -> ToolSpec {
    let mut props = json!({
        "host": {"type": "string"},
        "host_id": {"type": "string"}
    });
    let mut required = vec![];
    if name.contains("container") || name.contains("haproxy") || name.starts_with("sample_") {
        props["container"] =
            json!({"type":"string","description":"Exact container name or ID. Omit for host."});
        if name.contains("container") {
            required.push("container")
        }
    }
    if name.contains("_process_") || name == "get_cgroup_memory" {
        for field in ["pid", "uid", "start_ticks"] {
            props[field] = json!({"type":"integer"});
            required.push(field)
        }
    }
    if name.starts_with("sample_") {
        props["count"] = json!({"type":"integer","minimum":2,"maximum":6});
        props["interval"] = json!({"type":"integer","minimum":1,"maximum":5});
    }
    if name.ends_with("_history") {
        props["minutes"] = json!({"type":"integer","minimum":5,"maximum":1440})
    }
    ToolSpec {
        name,
        description: if name.contains("_process_") {
            "L0. Use pid/uid/start_ticks from this host's get_top_memory_processes or get_container_processes."
        } else if name.contains("haproxy") {
            "L0. Only the administrator-configured target. Never enable an unavailable socket."
        } else {
            "L0. Read-only resource evidence. Exact identity, no command parameters."
        },
        parameters: json!({"type":"object","properties":props,"required":required,"additionalProperties":false}),
    }
}
fn unavailable() -> AppError {
    AppError::BadRequest("unavailable".into())
}
pub fn target(host: &str, name: &str) -> Value {
    let targets = crate::config::value("OPSLINK_DIAGNOSTIC_TARGETS")
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or(Value::Null);
    targets[host][name].clone()
}
pub enum Program {
    Read,
    Patch,
    Reload,
}
pub async fn invoke(ssh: &ManagedSshSession, request: Value, program: Program) -> AppResult<Value> {
    invoke_in(ssh, request, program, None).await
}
pub async fn identity(ssh: &ManagedSshSession, name: &str) -> AppResult<Value> {
    let name = validate_container_id(name)?;
    if !name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(unavailable());
    }
    let fmt = "{{.Id}} {{.Name}} {{.State.StartedAt}} {{.State.OOMKilled}} {{.State.Running}} {{if index .State \"Health\"}}{{.State.Health.Status}}{{else}}none{{end}}";
    let res = ssh
        .exec_command(
            &format!("docker container inspect --format '{fmt}' -- {name}"),
            Duration::from_secs(8),
            512,
        )
        .await?;
    let parts = res.stdout.split_whitespace().collect::<Vec<_>>();
    let [id, actual, started, oom, running, health] = parts.as_slice() else {
        return Err(unavailable());
    };
    if res.exit_code != Some(0)
        || res.truncated
        || !valid_id(id)
        || !(*id == name || actual.strip_prefix('/') == Some(name))
        || *running != "true"
        || *oom != "false"
    {
        return Err(unavailable());
    }
    Ok(json!({"id":id,"started":started,"health":health}))
}
fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
pub async fn invoke_in(
    ssh: &ManagedSshSession,
    request: Value,
    program: Program,
    id: Option<&str>,
) -> AppResult<Value> {
    static READ: LazyLock<String> = LazyLock::new(|| {
        format!(
            "python3 -I -B -c '{}'",
            include_str!("diagnostic.py").replace('\'', "'\\''")
        )
    });
    static PATCH: LazyLock<String> = LazyLock::new(|| {
        format!(
            "python3 -I -B -c '{}'",
            include_str!("config_patch.py").replace('\'', "'\\''")
        )
    });
    static RELOAD: LazyLock<String> = LazyLock::new(|| {
        let script = format!(
            "__name__='probe'\n{}\n{}",
            include_str!("diagnostic.py"),
            include_str!("haproxy_reload.py")
        );
        format!("python3 -I -B -c '{}'", script.replace('\'', "'\\''"))
    });
    let script = match program {
        Program::Read => &*READ,
        Program::Patch => &*PATCH,
        Program::Reload => &*RELOAD,
    };
    let cmd = match id {
        Some(cid) if valid_id(cid) => format!("docker exec -i {cid} {script}"),
        Some(_) => return Err(unavailable()),
        None => script.clone(),
    };
    let (mut channel, _lease) = ssh.open_exec_stream(&cmd).await?;
    channel
        .data_bytes(bytes::Bytes::from(request.to_string()))
        .await
        .map_err(|_| unavailable())?;
    channel.eof().await.map_err(|_| unavailable())?;
    let mut raw = Vec::new();
    let mut exit = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if raw.len() + data.len() > 65536 {
                    return Err(unavailable());
                }
                raw.extend_from_slice(&data);
            }
            ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    if exit != Some(0) {
        return Err(unavailable());
    }
    serde_json::from_slice(&raw).map_err(|_| unavailable())
}
fn summary(rows: &[Value]) -> Value {
    let pairs = rows
        .iter()
        .filter_map(|r| Some((r["time"].as_f64()?, r["kib"].as_f64()?)))
        .collect::<Vec<_>>();
    let n = pairs.len();
    if n < 2 {
        return json!({"status":"insufficient_history","count":n});
    }
    let mut y = pairs.iter().map(|v| v.1).collect::<Vec<_>>();
    y.sort_by(f64::total_cmp);
    let mean = y.iter().sum::<f64>() / n as f64;
    let t = pairs.iter().map(|v| v.0).sum::<f64>() / n as f64;
    let cov = pairs.iter().map(|(x, y)| (x - t) * (y - mean)).sum::<f64>();
    let var = pairs.iter().map(|(x, _)| (x - t).powi(2)).sum::<f64>();
    let pct = |p: usize| y[(n * p).div_ceil(100) - 1];
    let first = pairs[0].1;
    let last = pairs[n - 1].1;
    json!({"unit":"KiB","count":n,"min":y[0],"max":y[n-1],"mean":mean,"median":(y[(n-1)/2]+y[n/2])/2.,"p95":pct(95),"p99":pct(99),"baseline":first,"last":last,"delta":last-first,"growth_pct":(first>0.).then(||100.*(last-first)/first),"slope_kib_sec":(var>0.).then(||cov/var),"interpretation":"Check comparable traffic, caching, pool retention and accounting before inferring a leak."})
}
async fn history(st: &AppState, host: &str, container: &str, minutes: i64) -> AppResult<Value> {
    let host = host.to_owned();
    let id = container.to_owned();
    let since = (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
    let rows=st.db.with_conn(move|c|{
 // Extract only the selected series, never materialize full snapshot history.
 let mut q=c.prepare("SELECT unixepoch(m.sampled_at),json_extract(j.value,'$.id'),json_extract(j.value,'$.mem_usage') FROM host_metrics m,json_each(m.payload_json,'$.containers') j WHERE m.host_id=?1 AND m.sampled_at>=?2 AND ?3 IN (json_extract(j.value,'$.name'),json_extract(j.value,'$.id'),json_extract(j.value,'$.short_id')) ORDER BY m.sampled_at DESC LIMIT 4320")?;
 let mut rows=q.query(params![host,since,id])?;
 let mut data=Vec::new();let mut identity=None;
 while let Some(r)=rows.next()?{
 let cid=r.get::<_,String>(1)?;
 if identity.as_ref().is_some_and(|old|old!=&cid){break}
 identity=Some(cid);
 if let Some(s)=r.get::<_,Option<String>>(2)? && let Some(mib)=s.split('/').next().and_then(crate::api::monitor::parse_docker_size_mib){
 data.push(json!({"time":r.get::<_,i64>(0)?,"kib":mib*1024.}))
 }}
 data.reverse();Ok((identity,data))
 }).await?;
    let summary = summary(&rows.1);
    let samples = rows
        .1
        .iter()
        .step_by(rows.1.len().div_ceil(24).max(1))
        .collect::<Vec<_>>();
    Ok(
        json!({"ok":rows.1.len()>=2,"source":"host_metrics","container_id":rows.0,"summary":summary,"samples":samples}),
    )
}
use rusqlite::params;
async fn perform(
    st: &AppState,
    host: &str,
    tool: &str,
    args: &Value,
    prior: Option<&Value>,
) -> AppResult<Value> {
    if (!enabled() && !CORE_READONLY_NAMES.contains(&tool)) || !NAMES.contains(&tool) {
        return Err(unavailable());
    }
    let spec = NAMES
        .iter()
        .copied()
        .find(|s| *s == tool)
        .map(spec)
        .ok_or_else(unavailable)?;
    if args.as_object().is_none_or(|o| {
        o.keys()
            .any(|k| spec.parameters["properties"].get(k).is_none())
    }) {
        return Err(unavailable());
    }
    let name = match args.get("container") {
        Some(v) => validate_container_id(v.as_str().ok_or_else(unavailable)?)?,
        None if !tool.contains("container") => "@host",
        _ => return Err(unavailable()),
    };
    let int = |key: &str, default, min, max| {
        let v = if args.get(key).is_some() {
            args[key].as_i64().ok_or_else(unavailable)?
        } else {
            default
        };
        if v < min || v > max {
            return Err(unavailable());
        }
        Ok(v)
    };
    if tool == "get_container_metric_history" {
        return history(st, host, name, int("minutes", 60, 5, 1440)?).await;
    }
    let _permit = if tool.starts_with("sample_") {
        Some(SAMPLES.try_acquire().map_err(|_| unavailable())?)
    } else {
        None
    };
    let count = int("count", 3, 2, 6)?;
    let interval = int("interval", 2, 1, 5)?;
    if (count - 1) * interval > 20 {
        return Err(unavailable());
    }
    let config = target(host, name);
    if tool.contains("haproxy") && !config.is_object() {
        return Ok(json!({"ok":false,"status":"unavailable","reason":"no_authorized_target"}));
    }
    let inside = config["in_container"] == true
        && name != "@host"
        && (tool.contains("haproxy")
            || tool == "sample_container_metrics"
            || matches!(
                tool,
                "get_container_cgroup_stats"
                    | "get_container_processes"
                    | "inspect_container_safe"
                    | "get_container_health"
                    | "get_container_metrics"
                    | "get_container_resource_limits"
            ));
    if !inside
        && (tool == "get_haproxy_memory" || tool == "sample_haproxy_metrics")
        && name != "@host"
    {
        return Err(unavailable());
    }
    let mut req =
        json!({"tool":tool,"container":name,"target":config,"count":count,"interval":interval});
    if let Some(previous) = prior {
        req["prior_log"] = previous["data"]["log"]["cursor"].clone();
    }
    if tool.contains("_process_") || tool == "get_cgroup_memory" {
        req["identity"] = json!({"pid":int("pid",0,1,4194304)?,"uid":int("uid",-1,0,u32::MAX as i64)?,"start_ticks":int("start_ticks",-1,0,i64::MAX)?})
    }
    let ssh = st.ssh_pool.get_or_connect(host, &st.db, &st.vault).await?;
    let instance = if inside {
        if tool == "get_haproxy_reload_status" {
            return Err(unavailable());
        }
        let instance = identity(&ssh, name).await?;
        req["instance"] = instance.clone();
        if tool == "sample_container_metrics" {
            req["tool"] = json!("sample_haproxy_metrics");
        }
        req["container"] = json!("@host");
        instance
    } else {
        Value::Null
    };
    let mut v = tokio::time::timeout(
        Duration::from_secs(40),
        invoke_in(&ssh, req, Program::Read, instance["id"].as_str()),
    )
    .await
    .map_err(|_| unavailable())??;
    if inside {
        if identity(&ssh, name).await? != instance {
            return Err(unavailable());
        }
        v["instance"] = instance;
        v["target"] = json!(name);
        v["host_id"] = json!(host);
    }
    if let Some(a) = v["data"]["samples"].as_array() {
        let stats = summary(a);
        v["summary"] = stats;
        if matches!(tool, "sample_container_metrics" | "sample_haproxy_metrics") {
            v["memory_goal_kib"] = config["memory_goal_kib"].clone();
            v["assessment"] = assess(&v);
        }
        v["target"] = json!(name);
        v["host_id"] = json!(host)
    }
    Ok(v)
}
pub async fn run(st: &AppState, host: &str, tool: &str, args: &Value) -> ToolExecutionOutcome {
    observe(st, host, tool, args, None).await
}
pub async fn observe(
    st: &AppState,
    host: &str,
    tool: &str,
    args: &Value,
    prior: Option<&Value>,
) -> ToolExecutionOutcome {
    let result = perform(st, host, tool, args, prior)
        .await
        .unwrap_or_else(|_| json!({"ok":false,"status":"unavailable"}));
    let ok = result["ok"] == true;
    ToolExecutionOutcome {
        ok,
        preview: format!(
            "{tool} · {}",
            if ok {
                "已采集"
            } else {
                result["status"].as_str().unwrap_or("证据不足")
            }
        ),
        result_json: result,
        created_proposal: None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trend_empty_and_growth() {
        assert_eq!(summary(&[])["status"], "insufficient_history");
        let data = summary(&[
            json!({"time":1,"kib":2}),
            json!({"time":2,"kib":4}),
            json!({"time":3,"kib":6}),
        ]);
        assert_eq!(data["slope_kib_sec"], 2.);
        assert_eq!(data["growth_pct"], 200.);
        assert_eq!(data["median"], 4.);
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    #[tokio::test]
    async fn exact_container_history_stops_at_replacement_and_keeps_small_values() {
        let db = crate::db::Database::open_in_memory().unwrap();
        db.with_conn(|c|{
 c.execute_batch("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at) VALUES('test','dm','localhost','ops','password','0','0')")?;
 for (idx,cid) in ["old","new","new"].iter().enumerate(){
 let row=json!({"containers":[{"id":cid,"name":"HAProxy","mem_usage":"256KiB / 2GiB"},{"id":"other","name":"HAProxy-SNI","mem_usage":"40MiB / 2GiB"}]});
 c.execute("INSERT INTO host_metrics(host_id,sampled_at,payload_json) VALUES ('test',?,?)",params![(chrono::Utc::now()-chrono::Duration::minutes(5-idx as i64)).to_rfc3339(),row.to_string()])?;
 }
 Ok(())
 }).await.unwrap();
        let st = AppState::new(crate::config::Config::from_env(), db);
        let data = history(&st, "test", "HAProxy", 60).await.unwrap();
        assert_eq!(data["container_id"], "new");
        assert_eq!(data["summary"]["count"], 2);
        assert_eq!(data["summary"]["mean"], 256.);
        assert_eq!(
            history(&st, "test", "HAProxy-SNI", 60).await.unwrap()["summary"]["mean"],
            40960.
        );
        assert_eq!(history(&st, "test", "HA", 60).await.unwrap()["ok"], false);
    }
}

pub fn compare(before: &Value, after: &Value) -> Value {
    let Some(a) = before["data"]["samples"].as_array() else {
        return json!({"comparable":false,"reason":"no_baseline"});
    };
    let Some(b) = after["data"]["samples"].as_array() else {
        return json!({"comparable":false,"reason":"no_followup"});
    };
    if a.len() < 3
        || b.len() < 3
        || before["target"] != after["target"]
        || before["host_id"] != after["host_id"]
        || before["host_id"].as_str().is_none()
        || before["target"].as_str().is_none()
        || a[0]["metric"] != b[0]["metric"]
        || a.iter().chain(b).any(|item| {
            item["id"] != a[0]["id"]
                || item["kib"].as_f64().is_none()
                || item["time"].as_f64().is_none()
        })
        || a[0]["id"].as_str().is_none()
        || a[0]["id"] != b[0]["id"]
        || a.last().unwrap()["time"].as_f64() >= b[0]["time"].as_f64()
    {
        return json!({"comparable":false,"reason":"identity_or_window_changed"});
    }
    let average = |rows: &[Value], key: &str| {
        rows.iter()
            .map(|s| s[key].as_f64())
            .sum::<Option<f64>>()
            .map(|v| v / rows.len() as f64)
    };
    let mut matched = true;
    let mut load = json!({});
    for key in ["connections", "rate"] {
        let x = average(a, key);
        let y = average(b, key);
        load[key] = json!([x, y]);
        matched &= x
            .zip(y)
            .is_some_and(|(x, y)| x > 0. && (y - x).abs() <= x * 0.1);
    }
    let healthy = b.iter().all(|v| {
        v["health"] == "healthy" && (v["metric"] == "haproxy_rss_kib" || v["oom"] == false)
    });
    let baseline = summary(a);
    let current = summary(b);
    json!({"comparable":matched,"load":load,"tolerance_pct":10,"baseline":baseline,"followup":current,"healthy":healthy,"leak_confirmed":false})
}
#[cfg(test)]
mod compare_tests {
    use super::*;
    fn fixture(t: u64, n: u64) -> Value {
        json!({"host_id":"dm","target":"HAProxy","data":{"samples":(0..3).map(|i|json!({"id":"one","kib":300-i,"connections":n,"rate":23,"health":"healthy","oom":false,"time":t+i})).collect::<Vec<_>>()}})
    }
    #[test]
    fn demand_matched_active_load_and_identity() {
        let before = fixture(1, 80);
        let mut after = fixture(10, 82);
        assert_eq!(compare(&before, &after)["comparable"], true);
        assert_eq!(compare(&before, &fixture(10, 10))["comparable"], false);
        after["target"] = json!("HAProxy-SNI");
        assert_eq!(compare(&before, &after)["comparable"], false);
        assert_eq!(
            compare(&fixture(1, 0), &fixture(10, 0))["comparable"],
            false
        );
    }
}

/// A short window can establish compliance with an operator-defined objective.
/// It cannot establish a leak or a root cause.
pub fn assess(window: &Value) -> Value {
    let missing =
        |reason: &str| json!({"status":"insufficient","reason":reason,"leak_confirmed":false});
    let Some(rows) = window["data"]["samples"].as_array() else {
        return missing("samples");
    };
    let Some(goal) = window["memory_goal_kib"].as_u64().filter(|g| *g > 0) else {
        return missing("memory_goal_kib");
    };
    if window["instance"].is_object()
        && rows.iter().any(|r| {
            r["id"] != window["instance"]["id"]
                || r["started"] != window["instance"]["started"]
                || r["oom"] != false
                || !matches!(
                    window["instance"]["health"].as_str(),
                    Some("none" | "healthy")
                )
        })
    {
        return missing("container_changed_or_unhealthy");
    }
    if rows.len() < 3
        || rows
            .windows(2)
            .any(|p| p[0]["time"].as_f64() >= p[1]["time"].as_f64())
        || rows.iter().any(|r| {
            r["id"] != rows[0]["id"]
                || r["id"].as_str().is_none()
                || r["metric"] != rows[0]["metric"]
                || r["kib"].as_f64().is_none_or(|v| v <= 0.)
                || r["time"].as_f64().is_none()
                || r["connections"].as_u64().unwrap_or(0) == 0
                || r["rate"].as_u64().unwrap_or(0) == 0
                || r["health"] != "healthy"
                || r["errors"].as_u64().is_none()
                || r["errors"] != rows[0]["errors"]
                || match r["metric"].as_str() {
                    Some("haproxy_rss_kib") => {
                        r["identity"]["pid"].as_i64().is_none()
                            || r["identity"] != rows[0]["identity"]
                    }
                    Some("cgroup_current_kib") => {
                        r["oom"] != false
                            || r["started"].as_str().is_none()
                            || r["started"] != rows[0]["started"]
                    }
                    _ => true,
                }
        })
    {
        return missing("identity_load_health_or_errors");
    }
    let data = &window["data"];
    if data.get("http_status").is_some() && data["http_status"] != 200
        || data.get("log").is_some() && data["log"]["new_error_lines"] != 0
    {
        return missing("health_or_new_log_errors");
    }
    let s = summary(rows);
    let goal = goal as f64;
    let status = if s["min"].as_f64().unwrap() > goal {
        "above_goal"
    } else if s["max"].as_f64().unwrap() <= goal
        && s["growth_pct"].as_f64().is_some_and(|v| v <= 5.)
    {
        "within_goal"
    } else {
        "inconclusive"
    };
    json!({"status":status,"metric":rows[0]["metric"],"max_kib":s["max"],"goal_kib":goal,"leak_confirmed":false,"scope":"sample_window_only"})
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;
    fn window(start: u64, kib: u64) -> Value {
        json!({"target":"HAProxy","host_id":"test","memory_goal_kib":8192,"data":{"samples":(0..3).map(|i|json!({"id":"a","time":start+i,"started":"boot","metric":"cgroup_current_kib","kib":kib,"rate":50,"connections":80,"health":"healthy","oom":false,"errors":0})).collect::<Vec<_>>()}})
    }
    #[test]
    fn healthy_windows_require_evidence() {
        let mut failed = window(1, 8192);
        failed["data"]["http_status"] = json!(503);
        assert_eq!(assess(&failed)["status"], "insufficient");
        failed["data"]["http_status"] = json!(200);
        failed["data"]["log"] = json!({"new_error_lines":1});
        assert_eq!(assess(&failed)["status"], "insufficient");
        assert_eq!(assess(&window(1, 8193))["status"], "above_goal");
        assert_eq!(assess(&window(1, 8192))["status"], "within_goal");
        for (k, v) in [
            ("errors", json!(1)),
            ("rate", json!(0)),
            ("id", json!("b")),
            ("oom", json!(true)),
            ("kib", Value::Null),
        ] {
            let mut bad = window(1, 8192);
            bad["data"]["samples"][2][k] = v;
            assert_eq!(assess(&bad)["status"], "insufficient");
        }
    }
}
