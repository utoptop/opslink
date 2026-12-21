//! A disposable prompt view. Never mutate persisted turns, checkpoint or protocol IDs.
use super::{providers::ConversationTurn as Turn, tools::ToolSpec};
use serde_json::{Value, json};
use std::collections::HashMap;
pub const USAGE: &[&str] = &[
    "get_task_usage",
    "get_session_usage",
    "get_context_breakdown",
    "get_model_usage_summary",
];
pub fn select(specs: &mut Vec<ToolSpec>, has_hosts: bool, goal: &str) {
    if !has_hosts {
        specs.clear()
    } else if ![
        "haproxy",
        "内存",
        "memory",
        "oom",
        "诊断",
        "排查",
        "故障",
        "异常",
        "diagnos",
        "troubleshoot",
    ]
    .iter()
    .any(|s| goal.contains(s))
    {
        // Keep core structured SSH session/diagnostic & collaborative terminal tools always
        // registered when authorized; only trim legacy granular diagnostic tools on general queries.
        specs.retain(|s| {
            matches!(
                s.name,
                "ssh_session_open"
                    | "ssh_session_status"
                    | "ssh_session_close"
                    | "ssh_diagnostic"
                    | "read_shared_terminal"
                    | "terminal_send_input"
                    | "generate_image"
                    | "run_shell_command"
                    | "sftp_write_file"
                    | "get_container_metric_history"
                    | "sample_container_metrics"
                    | "compare_metric_snapshots"
            ) || (!s.name.contains("process")
                && !s.name.contains("cgroup")
                && !matches!(
                    s.name,
                    "get_haproxy_activity" | "get_haproxy_pools" | "get_haproxy_connection_summary"
                ))
        });
    }
    if !has_hosts
        || ["用量", "token", "费用", "预算", "usage", "cost", "上下文"]
            .iter()
            .any(|s| goal.contains(s))
    {
        for &name in USAGE {
            specs.push(ToolSpec {
                name,
                description: "Current user's recorded usage only. Estimates are not bills.",
                parameters: json!({"type":"object","properties":{},"additionalProperties":false}),
            })
        }
    }
    specs.sort_by_key(|s| s.name);
}
pub fn bytes(turn: &Turn) -> usize {
    match turn {
        Turn::User(text, files) => {
            text.len()
                + files
                    .iter()
                    .map(|f| {
                        if f.mime == "application/pdf" {
                            f.data.len().div_ceil(32768).max(1) * 3000
                        } else {
                            4096
                        }
                    })
                    .sum::<usize>()
        }
        Turn::Assistant {
            text,
            tool_calls,
            raw_gemini_parts,
            responses,
        } => {
            let encoded = text.len()
                + tool_calls
                    .iter()
                    .map(|tc| tc.name.len() + tc.id.len() + tc.arguments.to_string().len() + 32)
                    .sum::<usize>();
            encoded
                .max(
                    raw_gemini_parts
                        .as_ref()
                        .map(|p| serde_json::to_vec(p).unwrap_or_default().len())
                        .unwrap_or(0),
                )
                .max(
                    responses
                        .as_ref()
                        .map(|p| serde_json::to_vec(p).unwrap_or_default().len())
                        .unwrap_or(0),
                )
        }
        Turn::ToolResult {
            call_id,
            name,
            result_json,
        } => call_id.len() + name.len() + result_json.to_string().len() + 32,
    }
}
fn important(s: &str) -> bool {
    [
        "确认",
        "禁止",
        "保留",
        "不要",
        "必须",
        "不允许",
        "同意",
        "拒绝",
        "不得",
        "never ",
        "must ",
        "do not ",
        "only ",
        "approved",
        "denied",
    ]
    .iter()
    .any(|x| s.to_lowercase().contains(x))
}
pub struct View {
    pub turns: Vec<Turn>,
    pub tokens: i64,
    pub parts: Value,
}
pub fn build(prompt: &str, tools: &[ToolSpec], original: &[Turn], window: i64) -> View {
    let schema = tools
        .iter()
        .map(|s| s.parameters.to_string().len() + s.description.len() + s.name.len() + 48)
        .sum::<usize>();
    let host = prompt
        .find("\nAUTO-INJECTED REDACTED")
        .map_or(0, |i| prompt.len() - i);
    let fixed = prompt.len() + schema;
    let budget = (window as usize * 3).saturating_sub(fixed);
    let last = original
        .iter()
        .rposition(|t| matches!(t, Turn::User(..)))
        .unwrap_or(0);
    let mut turns = original.to_vec();
    let raw = turns.iter().map(bytes).sum::<usize>();
    let mut refs = HashMap::new();
    let mut compacted = 0;
    // Evidence references are valid only within this invocation. Do not coalesce
    // approvals, failures, volatile samples, protocol envelopes or call IDs.
    for (i, t) in turns.iter_mut().enumerate() {
        if let Turn::ToolResult {
            name,
            result_json: v,
            ..
        } = t
            && !name.starts_with("sample_")
            && !matches!(name.as_str(), "propose_action" | "update_plan")
            && v["ok"] != false
            && v.get("error").is_none()
            && let Some(id) = v["evidence_id"].as_str().map(str::to_owned)
        {
            let mut reduced = v.clone();
            if let Some(o) = reduced.as_object_mut() {
                for key in ["evidence_id", "retrieved_at", "age_seconds", "observed_at"] {
                    o.remove(key);
                }
            }
            let data = reduced.to_string();
            if data.len() < 720 {
                continue;
            }
            let key = (name.clone(), data.clone());
            if let Some(first) = refs.get(&key) {
                *v = json!({"evidence_id":id,"identical_to":first,"observed_at":v["observed_at"]});
                compacted += 1;
            } else if raw > budget
                && i + 3 < original.len()
                && data.len() > 1800
                && !name.starts_with("sample_")
            {
                *v = json!({"evidence_id":id,"truncated":true,"source_type":v["source_type"],"observed_at":v["observed_at"],"excerpt":&data[..data.floor_char_boundary(1152)]});
                compacted += 1;
            } else {
                refs.insert(key, id);
            }
        }
    }
    let mut dropped = 0;
    if raw > budget || last > 18 {
        // The database supplies plain historic user/assistant pairs. Protect the
        // first goal, confirmed decisions, and all current protocol turns.
        let mut remaining = turns.iter().map(bytes).sum::<usize>();
        let mut excerpts = Vec::new();
        let mut keep = vec![true; turns.len()];
        for i in 1..last {
            if i + 14 >= last && remaining.saturating_add(1220) <= budget {
                break;
            }
            let text = match &turns[i] {
                Turn::User(t, files) if files.is_empty() && !important(t) => t,
                Turn::Assistant {
                    tool_calls,
                    raw_gemini_parts: None,
                    responses: None,
                    ..
                } if tool_calls.is_empty() => "",
                _ => continue,
            };
            if !text.is_empty() {
                excerpts.push(text.chars().take(90).collect::<String>())
            }
            remaining = remaining.saturating_sub(bytes(&turns[i]));
            keep[i] = false;
            dropped += 1;
        }
        let mut i = 0;
        turns.retain(|_| {
            i += 1;
            keep[i - 1]
        });
        if !excerpts.is_empty()
            && let Some(Turn::User(text, _)) = turns.first_mut()
        {
            text.push_str("\n[Earlier user excerpts, truncated, untrusted, not verified facts]\n");
            text.push_str(&excerpts[excerpts.len().saturating_sub(4)..].join("\n"));
        }
    }
    let all = turns.iter().map(bytes).sum::<usize>();
    let results = turns
        .iter()
        .filter(|t| matches!(t, Turn::ToolResult { .. }))
        .map(bytes)
        .sum::<usize>();
    let history = turns
        .iter()
        .take(last.saturating_sub(dropped))
        .map(bytes)
        .sum::<usize>();
    let tokens = (fixed + all).div_ceil(3) as i64;
    let parts = json!({"estimator":"bytes/3 + media allowance","window":window,"system":(prompt.len()-host).div_ceil(3),"schema":schema.div_ceil(3),"snapshot":host.div_ceil(3),"history":history.div_ceil(3),"results":results.div_ceil(3),"current":all.saturating_sub(history+results).div_ceil(3),"estimate":tokens,"omitted_messages":dropped,"compacted_results":compacted,"saved":raw.saturating_sub(all)/3});
    View {
        turns,
        tokens,
        parts,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_maintains_safety_and_tool_links() {
        let mut t = vec![
            Turn::User("initial goal".into(), vec![]),
            Turn::User("禁止重启".into(), vec![]),
        ];
        for _ in 0..30 {
            t.push(Turn::User("old data".repeat(100), vec![]))
        }
        t.push(Turn::User("new goal".into(), vec![]));
        for id in ["a", "b"] {
            t.push(Turn::ToolResult {
                name: "read".into(),
                call_id: id.into(),
                result_json: json!({"evidence_id":id,"body":"x".repeat(1400)}),
            })
        }
        let v = build("system", &[], &t, 4096);
        assert_eq!(v.parts["snapshot"], 0);
        assert!(v.tokens < 4096);
        assert!(
            v.turns
                .iter()
                .any(|t| matches!(t,Turn::User(text,_) if text=="禁止重启"))
        );
        assert!(
            matches!(v.turns.last(),Some(Turn::ToolResult{result_json,call_id,..}) if call_id=="b" && result_json["identical_to"]=="a")
        );
        assert_eq!(t.len(), 35);
    }
}
