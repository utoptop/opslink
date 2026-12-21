use crate::{
    ai::{
        providers::*,
        proxy::{ResolvedHttpClient, build_http_client},
        tools::ToolSpec,
    },
    db::models::{AiProviderRecord, ProviderType},
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    state::AppState,
};
use axum::{Json, extract::State};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
pub struct Policy {
    pub strategy: String,
    pub providers: Vec<String>,
    pub inspection: bool,
}
pub async fn policy(st: &AppState) -> AppResult<Policy> {
    st.db
        .with_conn(|c| {
            let v = c
                .query_row("SELECT value FROM settings WHERE key='routes'", [], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            Ok(serde_json::from_str(v.as_deref().unwrap_or("{}"))?)
        })
        .await
}
pub async fn get(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    let stats=st.db.with_conn(|c|{
        let mut q=c.prepare("SELECT provider,successful,failed,latency,input_tokens,output_tokens FROM route_stats")?;
        Ok(q.query_map([],|r|{let n=|i|r.get::<_,i64>(i);Ok(json!({"id":r.get::<_,String>(0)?,"ok":n(1)?,"errors":n(2)?,"ms":n(3)?,"input":n(4)?,"output":n(5)?}))})?.collect::<Result<Vec<_>,_>>()?)
    }).await?;
    Ok(Json(json!({"policy":policy(&st).await?,"stats":stats})))
}
pub async fn save(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(policy): Json<Policy>,
) -> AppResult<Json<Value>> {
    let saved = st.db.list_ai_providers().await?;
    if !matches!(policy.strategy.as_str(), "off" | "fallback" | "balance")
        || policy.providers.len() > 8
        || (policy.strategy != "off" && policy.providers.is_empty())
        || policy
            .providers
            .iter()
            .enumerate()
            .any(|(i, id)| !saved.iter().any(|p| &p.id == id) || policy.providers[..i].contains(id))
    {
        return Err(AppError::BadRequest(
            "Choose 1–8 distinct saved providers".into(),
        ));
    }
    let value = serde_json::to_string(&policy)?;
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        tx.execute("INSERT OR REPLACE INTO settings VALUES('routes',?)",[value])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('ai.routing',?,?,'success',unixepoch())",params![policy.strategy,auth.session.identity.username])?;
        tx.commit()?;Ok(())
    }).await?;
    Ok(Json(json!({"ok":true})))
}
pub async fn candidates(st: &AppState, inspection: bool) -> AppResult<Vec<AiProviderRecord>> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let rule = policy(st).await?;
    if !matches!(rule.strategy.as_str(), "fallback" | "balance") || (inspection && !rule.inspection)
    {
        return Ok(vec![]);
    }
    let all = st.db.list_ai_providers().await?;
    let mut list = rule
        .providers
        .iter()
        .filter_map(|id| all.iter().find(|p| &p.id == id).cloned())
        .collect::<Vec<_>>();
    let n = list.len();
    if n == 0 {
        return Err(AppError::BadRequest(
            "Routing group has no available providers".into(),
        ));
    }
    if rule.strategy == "balance" {
        list.rotate_left(NEXT.fetch_add(1, Ordering::Relaxed) % n)
    }
    Ok(list)
}
pub struct Client {
    pub provider: AiProviderRecord,
    key: Zeroizing<String>,
    http: ResolvedHttpClient,
}
impl Client {
    pub async fn new(st: &AppState, p: AiProviderRecord, secs: u64) -> AppResult<Self> {
        let key = super::ai::provider_key(st, &p).await?;
        let http = build_http_client(
            p.proxy_mode,
            p.encrypted_custom_proxy_url.as_deref(),
            Some(format!("ai_provider:{}:proxy_url", p.id).as_bytes()),
            &st.db,
            &st.vault,
            &st.ss_tunnels,
            Duration::from_secs(12),
            Duration::from_secs(secs),
            true,
        )
        .await?;
        Ok(Self {
            provider: p,
            key,
            http,
        })
    }
    pub async fn profile(&self, model: &str) -> AppResult<Value> {
        let ep = ProviderEndpoint {
            provider_type: self.provider.provider_type,
            client: &self.http.client,
            base_url: &self.provider.base_url,
            api_key: &self.key,
            model,
        };
        let root = openai_root(ep.base_url);
        nexus::lookup(ep, root.strip_suffix("/v1").unwrap_or(root)).await
    }
    pub async fn receipt(&self, record: &mut Value, task: &str) {
        if self.provider.provider_type != ProviderType::Nexus {
            return;
        }
        let Some(id) = record["request_id"]
            .as_str()
            .filter(|v| v.starts_with("nx_"))
            .map(str::to_owned)
        else {
            return;
        };
        let base = openai_root(&self.provider.base_url);
        let root = base.strip_suffix("/v1").unwrap_or(base);
        for _ in 0..2 {
            let Ok(r) = self
                .http
                .client
                .get(format!("{root}/api/v1/requests/{id}"))
                .bearer_auth(self.key.as_str())
                .timeout(Duration::from_millis(1200))
                .send()
                .await
            else {
                return;
            };
            if !r.status().is_success() {
                return;
            }
            let Ok(v) = r.json::<Value>().await else {
                return;
            };
            if v["request_id"] != id || v["task_id"] != task || v["application_id"] != "opslink" {
                return;
            }
            if v["finished"].is_null() {
                tokio::time::sleep(Duration::from_millis(80)).await;
                continue;
            }
            for k in [
                "cached_tokens",
                "cache_write_tokens",
                "input_tokens",
                "output_tokens",
                "reasoning_tokens",
                "total_tokens",
                "first_token_ms",
                "elapsed_ms",
                "cost_micros",
                "charged_tokens",
            ] {
                if v[k].as_u64().is_some() {
                    record[k] = v[k].clone();
                }
            }
            for k in ["mode", "protocol", "endpoint", "cost_source", "real_model"] {
                if v[k].as_str().is_some_and(|s| {
                    s.len() <= 160
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"/-_.:@".contains(&b))
                }) {
                    record[k] = v[k].clone();
                }
            }
            record["receipt"] = json!(true);
            return;
        }
    }
    pub async fn turn<F: FnMut(String) + Send>(
        &self,
        st: &AppState,
        model: &str,
        prompt: &str,
        turns: &[ConversationTurn],
        tools: &[ToolSpec],
        delta: F,
    ) -> AppResult<LlmTurnResult> {
        self.turn_with_options(
            st,
            model,
            prompt,
            turns,
            tools,
            &crate::ai::gateway::GatewayTurnOptions::default(),
            delta,
            |_| {},
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn turn_with_options<F, R>(
        &self,
        st: &AppState,
        model: &str,
        prompt: &str,
        turns: &[ConversationTurn],
        tools: &[ToolSpec],
        opts: &crate::ai::gateway::GatewayTurnOptions,
        mut delta: F,
        mut on_reasoning: R,
    ) -> AppResult<LlmTurnResult>
    where
        F: FnMut(String) + Send,
        R: FnMut(String) + Send,
    {
        if self.provider.provider_type.is_local_provider()
            && self.provider.provider_type != ProviderType::Nexus
        {
            crate::ai::gateway::ssrf::validate_outbound_url(
                &st.db,
                &self.provider.base_url,
                true,
                "local_ai_provider",
            )
            .await?;
        }
        let mut merged_opts = opts.clone();
        if merged_opts.api_version.is_none() {
            merged_opts.api_version = self.provider.api_version.clone();
        }
        if merged_opts.organization_id.is_none() {
            merged_opts.organization_id = self.provider.organization_id.clone();
        }
        if merged_opts.project_id.is_none() {
            merged_opts.project_id = self.provider.project_id.clone();
        }
        if merged_opts.region.is_none() {
            merged_opts.region = self.provider.region.clone();
        }
        if let Some(enc_hdrs) = self.provider.encrypted_headers.as_deref()
            && let Ok(raw) = st
                .vault
                .decrypt(
                    format!("ai_provider:{}:headers", self.provider.id).as_bytes(),
                    enc_hdrs,
                )
                .await
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw)
        {
            for (k, v) in map {
                if let Some(val) = v.as_str() {
                    merged_opts.custom_headers.push((k, val.to_string()));
                }
            }
        }
        let ep = ProviderEndpoint {
            provider_type: self.provider.provider_type,
            client: &self.http.client,
            base_url: &self.provider.base_url,
            api_key: &self.key,
            model,
        };
        let start = Instant::now();
        let mut cbs = crate::ai::gateway::adapters::StreamCallbacks {
            on_text: &mut delta,
            on_reasoning: &mut on_reasoning,
        };
        let result = crate::ai::gateway::adapters::stream_unified_turn(
            ep,
            prompt,
            turns,
            tools,
            &merged_opts,
            &mut cbs,
        )
        .await
        .and_then(|out| {
            if out.text.is_empty() && out.images.is_empty() && out.tool_calls.is_empty() {
                Err(AppError::Upstream("Empty model response".into()))
            } else {
                Ok(out)
            }
        });
        let success = result.is_ok();
        let (input, output) = result.as_ref().map(|r| r.usage).unwrap_or_default();
        let ms = start.elapsed().as_millis() as i64;
        let id = self.provider.id.clone();
        let _=st.db.with_conn(move|c|{
            c.execute("INSERT INTO route_stats(provider,successful,failed,latency,input_tokens,output_tokens) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(provider) DO UPDATE SET successful=successful+?2,failed=failed+?3,latency=?4,input_tokens=input_tokens+?5,output_tokens=output_tokens+?6",params![id,success,!success,ms,input,output])?;Ok(())
        }).await;
        result
    }
}
