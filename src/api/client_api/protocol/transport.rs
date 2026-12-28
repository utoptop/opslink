//! A progress stream belongs to one POST. Authentication and catalog filtering
//! happen before its first event. The cancellation table holds no credentials.
use super::super::{Traffic, activity, public_id};
use super::{
    AppState, Call, HeaderMap, Key, Response, StatusCode, Value, envelope, invalid, json, single,
    tool_result,
};
use axum::response::{
    IntoResponse, Sse,
    sse::{Event, KeepAlive},
};
use futures_util::stream;
use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Hash, Eq, PartialEq)]
struct Scope {
    key: String,
    generation: i64,
    serial: i64,
    oauth_token: Option<String>,
    workspace_credential: Option<[u8; 32]>,
    session: Option<String>,
    id: String,
}

impl Scope {
    fn new(key: &Key, headers: &HeaderMap, id: &Value) -> Self {
        Self {
            key: key.id.clone(),
            generation: key.generation,
            serial: key.serial,
            oauth_token: key.oauth_token_id.clone(),
            // Rotating workspace keys retain their ID and have no serial.
            // During overlap, distinguish the two credentials without
            // retaining either proof in the in-flight table.
            workspace_credential: key
                .workspace_proof
                .as_ref()
                .map(|proof| *blake3::hash(proof.as_bytes()).as_bytes()),
            session: single(headers, "mcp-session-id").map(str::to_owned),
            // Retain JSON types so request IDs 1 and "1" cannot collide.
            id: id.to_string(),
        }
    }
}

#[derive(Default)]
pub(in crate::api::client_api) struct Inflight(Mutex<HashMap<Scope, Option<oneshot::Sender<()>>>>);

struct Registration {
    scope: Scope,
    traffic: Arc<Traffic>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.traffic
            .3
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.scope);
    }
}

impl Inflight {
    fn register(
        traffic: &Arc<Traffic>,
        scope: Scope,
    ) -> Option<(Registration, oneshot::Receiver<()>)> {
        let mut calls = traffic.3.0.lock().unwrap_or_else(|e| e.into_inner());
        if calls.contains_key(&scope) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        calls.insert(scope.clone(), Some(tx));
        Some((
            Registration {
                scope,
                traffic: traffic.clone(),
            },
            rx,
        ))
    }

    fn cancel(&self, scope: &Scope) {
        if let Some(tx) = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(scope)
            .and_then(Option::take)
        {
            let _ = tx.send(());
        }
    }
}

pub(super) fn cancel(st: &AppState, k: &Key, headers: &HeaderMap, id: &Value) {
    st.client_traffic.3.cancel(&Scope::new(k, headers, id));
}

// Allowlist reads where dropping the future cannot interrupt a mutation,
// abandon a durable job, or leave approval state indeterminate.
fn cancellable(name: &str) -> bool {
    matches!(
        name,
        "request_wait"
            | "request_status"
            | "hosts_list"
            | "fleet_status"
            | "host_metrics"
            | "metrics_history"
            | "containers_list"
            | "incidents_list"
            | "jobs_list"
            | "job_logs"
            | "network_probe"
            | "github_capabilities"
            | "github_repos_list"
            | "github_repo_get"
    )
}

fn accepts_sse(headers: &HeaderMap) -> bool {
    headers
        .get_all("accept")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|item| {
            let mut parts = item.split(';').map(str::trim);
            parts
                .next()
                .is_some_and(|t| t.eq_ignore_ascii_case("text/event-stream"))
                && parts.all(|p| match p.split_once('=') {
                    Some((key, value)) if key.trim().eq_ignore_ascii_case("q") => value
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q > 0.0 && q <= 1.0),
                    _ => true,
                })
        })
}

fn event(value: Value) -> Event {
    Event::default().data(value.to_string())
}

fn progress(token: &Value, n: u8, message: &str) -> Event {
    event(json!({"jsonrpc":"2.0","method":"notifications/progress",
        "params":{"progressToken":token,"progress":n,"total":2,"message":message}}))
}

fn stream_reply(token: Value, work: impl Future<Output = Value> + Send + 'static) -> Response {
    // Finite queue: exactly two progress events and one JSON-RPC reply.
    // Disconnecting never means rolling back an already submitted operation.
    let (tx, rx) = mpsc::channel(3);
    tokio::spawn(async move {
        let _ = tx.send(progress(&token, 1, "Request accepted")).await;
        let reply = work.await;
        let _ = tx.send(progress(&token, 2, "Response ready")).await;
        let _ = tx.send(event(reply)).await;
    });
    let stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|e| (Ok::<_, Infallible>(e), rx))
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub(super) async fn invoke(
    st: &AppState,
    key: &Key,
    headers: &HeaderMap,
    input: &Value,
    call: Call<'_>,
) -> Response {
    let id = &input["id"];
    let token = input["params"]["_meta"].get("progressToken");
    if let Some(t) = token
        && !(t.is_i64() || t.is_u64() || t.as_str().is_some_and(public_id))
    {
        return invalid(id, "Invalid progress token");
    }
    let github_read = call.name == "github_operation"
        && call.args["operation"].as_str().is_some_and(|op| {
            super::super::github::operations::preview_method(op).ok() == Some("GET")
        });
    let (guard, cancel) = if cancellable(call.name) || github_read {
        let scope = Scope::new(key, headers, id);
        let Some((guard, rx)) = Inflight::register(&st.client_traffic, scope) else {
            return super::error(
                id,
                StatusCode::CONFLICT,
                -32600,
                "Duplicate in-flight request ID",
            );
        };
        (Some(guard), Some(rx))
    } else {
        (None, None)
    };
    let st = st.clone();
    let key = key.clone();
    let name = call.name.to_owned();
    let id = id.clone();
    let work = async move {
        let result =
            activity::dispatch_cancellable(&st, &key, "mcp", &name, call.args, cancel).await;
        drop(guard);
        envelope(&id, call.modern, tool_result(result))
    };
    if let Some(token) = token.filter(|_| accepts_sse(headers)) {
        stream_reply(token.clone(), work)
    } else {
        axum::Json(work.await).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancel_is_scoped_to_credential_session_and_typed_id() {
        let traffic = Arc::new(Traffic::default());
        let a = Key {
            id: "a".into(),
            oauth_token_id: Some("grant".into()),
            ..Default::default()
        };
        let mut h = HeaderMap::new();
        h.insert("mcp-session-id", "session".parse().unwrap());
        let scope = Scope::new(&a, &h, &json!(1));
        let (guard, mut rx) = Inflight::register(&traffic, scope.clone()).unwrap();
        assert!(Inflight::register(&traffic, scope.clone()).is_none());
        for other in [
            Scope::new(&a, &h, &json!("1")),
            Scope::new(&a, &HeaderMap::new(), &json!(1)),
            Scope {
                key: "other".into(),
                ..scope.clone()
            },
            Scope {
                serial: 2,
                ..scope.clone()
            },
            Scope {
                oauth_token: None,
                ..scope.clone()
            },
        ] {
            traffic.3.cancel(&other);
            assert!(matches!(
                rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
        traffic.3.cancel(&scope);
        rx.await.unwrap();
        drop(guard);
        assert!(Inflight::register(&traffic, scope).is_some());
        assert!(cancellable("request_wait"));
        for name in [
            "cloud_api_call",
            "github_api_call",
            "server_exec",
            "terminal_send",
            "future_tool",
        ] {
            assert!(!cancellable(name));
        }
    }

    #[tokio::test]
    async fn cancellation_notifications_respect_overlapping_workspace_keys()
    -> crate::error::AppResult<()> {
        let state = AppState::new(
            crate::config::Config::from_env(),
            crate::db::Database::open_in_memory()?,
        );
        let active = Key {
            id: "workspace:shared".into(),
            scopes: vec!["github.read".into()],
            workspace_proof: Some("current-proof".into()),
            ..Default::default()
        };
        let previous = Key {
            workspace_proof: Some("previous-proof".into()),
            ..active.clone()
        };
        let mut headers = HeaderMap::new();
        headers.insert("mcp-session-id", "same-session".parse().unwrap());
        let scope = Scope::new(&active, &headers, &json!(42));
        let (_guard, mut rx) = Inflight::register(&state.client_traffic, scope).unwrap();
        let cancel = json!({"jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":42,"reason":"no longer needed"}});
        let mut malformed = cancel.clone();
        malformed["params"]["reason"] = json!({"text":"unexpected object"});
        for (caller, message) in [(&previous, cancel.clone()), (&active, malformed)] {
            let response = super::super::mcp(&state, caller, &headers, message).await?;
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert!(matches!(
                rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
        let response = super::super::mcp(&state, &active, &headers, cancel).await?;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(rx.try_recv(), Ok(()));
        Ok(())
    }

    #[tokio::test]
    async fn progress_is_opt_in_and_ends_with_one_response() {
        let mut h = HeaderMap::new();
        for accept in [
            "application/json",
            "text/event-stream;q=0",
            "text/event-stream-x",
        ] {
            h.insert("accept", accept.parse().unwrap());
            assert!(!accepts_sse(&h));
        }
        h.insert(
            "accept",
            "application/json, text/event-stream".parse().unwrap(),
        );
        assert!(accepts_sse(&h));
        let response = stream_reply(json!("p"), async {
            envelope(&json!(7), false, json!({"isError":false}))
        });
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let messages: Vec<Value> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .filter_map(|s| s.strip_prefix("data:"))
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(messages.len(), 3);
        for (index, msg) in messages[..2].iter().enumerate() {
            assert_eq!(msg["method"], "notifications/progress");
            assert_eq!(msg["params"]["progressToken"], "p");
            assert_eq!(msg["params"]["progress"], index + 1);
        }
        assert_eq!(messages[2]["id"], 7);
        assert_eq!(messages[2]["result"]["isError"], false);
    }
}
