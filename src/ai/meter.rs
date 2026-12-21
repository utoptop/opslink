//! Per-future telemetry. No keys, URLs, request bodies or prompts are recorded.
use crate::db::models::ProviderType;
use reqwest::{RequestBuilder, Response};
use serde_json::{Value, json};
use std::{cell::RefCell, time::Instant};
struct Trace {
    started: Instant,
    task: String,
    sid: String,
    data: Value,
    profile: Option<Value>,
}
tokio::task_local! {static TRACE: RefCell<Trace>;}
pub async fn measure<F: Future>(
    task: &str,
    sid: &str,
    profile: Option<Value>,
    f: F,
) -> (F::Output, Value, Option<Value>) {
    let info = Trace {
        started: Instant::now(),
        task: task.into(),
        sid: sid.into(),
        data: json!({"attempts":[]}),
        profile,
    };
    TRACE
        .scope(RefCell::new(info), async move {
            let result = f.await;
            TRACE.with(|cell| {
                let mut t = cell.borrow_mut();
                (result, t.data.take(), t.profile.take())
            })
        })
        .await
}
pub fn profile() -> Option<Value> {
    TRACE
        .try_with(|cell| cell.borrow().profile.clone())
        .ok()
        .flatten()
}
pub fn remember(v: &Value) {
    let _ = TRACE.try_with(|cell| cell.borrow_mut().profile = Some(v.clone()));
}
pub fn tag(req: RequestBuilder, kind: ProviderType) -> RequestBuilder {
    if kind != ProviderType::Nexus {
        return req;
    }
    let req = req.header("X-Application-ID", "opslink");
    if let Ok((task, sid)) = TRACE.try_with(|cell| {
        let t = cell.borrow();
        (t.task.clone(), t.sid.clone())
    }) {
        req.header("X-Task-ID", task).header("X-Session-ID", sid)
    } else {
        req
    }
}
pub fn response(r: &Response, protocol: &str) {
    let _=TRACE.try_with(|cell|{
        let mut t=cell.borrow_mut();
        let id=["x-nexus-request-id","x-request-id","request-id"].iter().find_map(|h|r.headers().get(*h)?.to_str().ok()).filter(|s|s.len()<=100 && s.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_.".contains(&b)));
        let attempt=json!({"request_id":id,"protocol":protocol,"status":r.status().as_u16(),"elapsed_ms":t.started.elapsed().as_millis()});
        t.data["attempts"].as_array_mut().unwrap().push(attempt);
        t.data["request_id"]=json!(id);t.data["protocol"]=json!(protocol);
    });
}
pub fn first() {
    let _ = TRACE.try_with(|cell| {
        let mut t = cell.borrow_mut();
        if t.data["first_ms"].is_null() {
            t.data["first_ms"] = json!(t.started.elapsed().as_millis());
        }
    });
}
pub fn usage(u: &Value) {
    let _ = TRACE.try_with(|cell| {
        let mut t = cell.borrow_mut();
        for (field, keys) in [
            (
                "cached_tokens",
                &[
                    "/prompt_tokens_details/cached_tokens",
                    "/input_tokens_details/cached_tokens",
                    "/cache_read_input_tokens",
                    "/cachedContentTokenCount",
                    "/prompt_cache_hit_tokens",
                ][..],
            ),
            (
                "cache_write_tokens",
                &["/cache_creation_input_tokens", "/cache_write_tokens"][..],
            ),
            (
                "reasoning_tokens",
                &[
                    "/completion_tokens_details/reasoning_tokens",
                    "/output_tokens_details/reasoning_tokens",
                    "/thoughtsTokenCount",
                ][..],
            ),
            ("total_tokens", &["/total_tokens", "/totalTokenCount"][..]),
        ] {
            if let Some(n) = keys.iter().find_map(|k| u.pointer(k)?.as_u64()) {
                t.data[field] = json!(n)
            }
        }
    });
}
pub fn prices(model: &str, profile: Option<&Value>, fallback: (f64, f64)) -> Value {
    let prices = crate::config::value("OPSLINK_AGENT_MODEL_PRICES")
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_default();
    let mut p = json!({});
    for (key, default) in [
        ("input", fallback.0),
        ("output", fallback.1),
        ("cache_read", 0.),
        ("cache_write", 0.),
    ] {
        let price = prices[model][key]
            .as_f64()
            .or_else(|| profile?["pricing"][key].as_f64())
            .or_else(|| (default > 0.).then_some(default))
            .filter(|n| n.is_finite() && *n >= 0. && *n <= 1e6);
        p[key] = json!(price);
    }
    p
}
pub fn charge(m: &mut Value, prices: &Value, input: i64, output: i64) -> Option<f64> {
    let reported = m["cost_micros"].as_u64().map(|n| n as f64 / 1e6);
    let estimate = || {
        let pi = prices["input"].as_f64()?;
        let po = prices["output"].as_f64()?;
        let read = m["cached_tokens"].as_i64().unwrap_or(0).clamp(0, input);
        let write = m["cache_write_tokens"]
            .as_i64()
            .unwrap_or(0)
            .clamp(0, input - read);
        let cost = ((input - read - write) as f64 * pi
            + read as f64 * prices["cache_read"].as_f64().unwrap_or(pi)
            + write as f64 * prices["cache_write"].as_f64().unwrap_or(pi)
            + output as f64 * po)
            / 1e6;
        Some(cost)
    };
    let local = estimate();
    m["local_estimate"] = json!(local);
    if reported.is_none() && local.is_some() {
        m["cost_source"] = json!("local_estimate")
    }
    reported.or(local)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn costs_do_not_add_cache_or_gateway_twice() {
        let mut m = json!({"cached_tokens":40,"cache_write_tokens":10,"reasoning_tokens":10});
        let p = json!({"input":2,"output":4,"cache_read":1,"cache_write":3});
        assert_eq!(charge(&mut m, &p, 100, 20), Some(250. / 1e6));
        m["cost_micros"] = json!(44);
        assert_eq!(charge(&mut m, &p, 100, 20), Some(44. / 1e6));
    }
}
