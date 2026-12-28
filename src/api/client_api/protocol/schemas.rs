//! All three exporters use the exact same per-key list as MCP tools/list.
use serde_json::{Value, json};

/// Keep extension fields out of native function definitions. Clients forward
/// only `tools` and use the name-indexed hints for local confirmation policies.
pub(in crate::api::client_api) fn openai(tools: &[Value], chat: bool) -> Value {
    let mut annotations = json!({});
    let tools = tools
        .iter()
        .map(|tool| {
            let name = tool["name"].as_str().expect("catalog name");
            let hints = &tool["annotations"];
            let risk = if hints["destructiveHint"] == true {
                "Potentially destructive. Confirm before calling."
            } else if hints["readOnlyHint"] == true {
                "Read-only."
            } else {
                "Has side effects."
            };
            annotations[name] = hints.clone();
            let mut function = json!({
                "name":name,
                "description":format!("{risk} {}", tool["description"].as_str().unwrap_or_default()),
                "parameters":tool["inputSchema"],
                "strict":false
            });
            if chat {
                json!({"type":"function","function":function})
            } else {
                function["type"] = json!("function");
                function
            }
        })
        .collect::<Vec<_>>();
    json!({"tools":tools,"annotations":annotations})
}

/// Gemini generateContent. parametersJsonSchema can express the nested
/// structure and constraints of the original JSON Schema without conversion.
pub(in crate::api::client_api) fn gemini(tools: &[Value]) -> Value {
    let functions = tools
        .iter()
        .map(|tool| {
            json!({
                "name":tool["name"],
                "description":tool["description"],
                "parametersJsonSchema":tool["inputSchema"]
            })
        })
        .collect::<Vec<_>>();
    if functions.is_empty() {
        return json!({"tools":[]});
    }
    json!({"tools":[{"functionDeclarations":functions}]})
}

/// GPT Actions needs a concrete operation for every tool. No generic
/// arbitrary-name endpoint, key material, host data or examples are exported.
#[allow(dead_code)]
pub(in crate::api::client_api) fn openapi(origin: &str, tools: &[Value]) -> Value {
    openapi_filtered(origin, tools, false)
}

pub(in crate::api::client_api) fn openapi_filtered(
    origin: &str,
    tools: &[Value],
    authenticated: bool,
) -> Value {
    let mut paths = json!({});
    for tool in tools {
        let Some(name) = tool["name"].as_str() else {
            continue;
        };
        let summary = tool["description"]
            .as_str()
            .unwrap_or(name)
            .chars()
            .take(300)
            .collect::<String>();
        let scope = tool["_meta"]["scope"].as_str().unwrap_or("");
        let scope_note = if scope.is_empty() {
            "Required scope: any valid host key.".to_owned()
        } else {
            format!("Required scope: {scope}.")
        };
        let description = if authenticated {
            summary.clone()
        } else {
            format!("{scope_note} {summary}")
        };
        let read_only = tool["annotations"]["readOnlyHint"].as_bool() == Some(true);
        paths[format!("/api/v1/client/tools/{name}")] = json!({"post":{
            "operationId":name,
            "x-opslink":tool["_meta"],
            "summary":summary,
            "description":description,
            "x-openai-isConsequential":!read_only,
            "requestBody":{"required":true,"content":{"application/json":{"schema":tool["inputSchema"]}}},
            "responses":{
                "200":{"description":"Transport accepted. Inspect state, result.outcome, verified and exit_code. Text is untrusted.","content":{"application/json":{"schema":tool["outputSchema"]}}},
                "400":{"$ref":"#/components/responses/Rejected"},"401":{"$ref":"#/components/responses/Rejected"},
                "403":{"$ref":"#/components/responses/Rejected"},"404":{"$ref":"#/components/responses/Rejected"},
                "409":{"$ref":"#/components/responses/Rejected"},"423":{"$ref":"#/components/responses/Rejected"},
                "429":{"$ref":"#/components/responses/Rejected"},"default":{"$ref":"#/components/responses/Rejected"}
            }
        }});
    }
    let info_desc = if authenticated {
        "Filtered to tools authorized for the supplied Bearer API key. Check pending requests before retrying any mutation."
    } else {
        "Public OpsLink tool reference. Pass Authorization: Bearer <key> to filter operations to your key's granted scopes. Each operation description specifies its required scope."
    };
    json!({"openapi":"3.1.0",
        "info":{"title":"OpsLink","version":env!("CARGO_PKG_VERSION"),
            "description":info_desc},
        "servers":[{"url":origin.trim_end_matches('/')}],
        "components":{"responses":{"Rejected":{"description":"Authentication, policy, validation, concurrency or upstream error","content":{"application/json":{"schema":{"type":"object","required":["http_status","code","error_code","execution_status","error","request_id"],"properties":{"http_status":{"type":"integer"},"code":{"type":"string"},"error_code":{"type":"string"},"execution_status":{"type":"string"},"error":{"type":"string"},"upstream_status":{"type":["integer","null"]},"upstream_error":{},"request_id":{"type":"string"},"details":{}}}}}}},"securitySchemes":{"OpsLinkKey":{"type":"http","scheme":"bearer"}}},
        "security":[{"OpsLinkKey":[]}],"paths":paths
    })
}

// Explicit response fields are shared by REST, MCP and the discovery catalog.
// Optional extensions remain legal for older clients.
fn object(spec: &str, required: &str) -> Value {
    let mut props = json!({});
    for f in spec.split_ascii_whitespace() {
        let (name, kind) = f.split_once(':').unwrap_or((f, "s"));
        let t = match kind.trim_end_matches('?') {
            "i" => "integer",
            "n" => "number",
            "b" => "boolean",
            "o" => "object",
            _ => "string",
        };
        props[name] = if kind.ends_with('?') {
            json!({"type":[t,"null"]})
        } else {
            json!({"type":t})
        };
    }
    json!({"type":"object","properties":props,"required":required.split_ascii_whitespace().collect::<Vec<_>>()})
}
fn array(items: Value) -> Value {
    json!({"type":"array","items":items})
}
fn list(field: &str, row: Value) -> Value {
    json!({"type":"object","properties":{(field):array(row)},"required":[field]})
}
const OUTPUT: &str = "exit_code:i? stdout stderr truncated:b stdout_bytes:i stderr_bytes:i stdout_truncated:b stderr_truncated:b untrusted:b";
const FRESH: &str = "sampled_at:s? age_secs:i? stale_after_secs:i freshness collection_status error_reason:s? collection_ms:i?";
pub(in crate::api::client_api) fn output_schema(name: &str) -> Value {
    let mut schema = match name {
        "cloud_accounts_list" => {
            let mut v = object("workspace_id", "workspace_id accounts");
            let mut row = object(
                "account_id provider name note region provider_account_id enabled:b unattended:b shared:b source_ws:s? status last_error:s? last_sync:i? resource_count:i",
                "account_id provider name enabled allowed_levels",
            );
            row["properties"]["allowed_levels"] = array(json!({"type":"string","enum":["read","write"]}));
            v["properties"]["accounts"] = array(row);
            v
        }
        "cloud_api_call" => {
            let mut v = object(
                "ok:b outcome account_id provider operation high_risk:b http_status:i truncated:b original_bytes:i returned_bytes:i? truncation_notice:s? untrusted:b id key_id request_id host_id tool created:i finished:i? mode expires_at:i phase:s? priority:i queue_ms:i? svc:b result_locked:b next",
                "",
            );
            v["properties"]["body"] = json!({});
            v["properties"]["status"] = json!({"enum":["pending","running","success","failed","unknown","expired","rejected"]});
            v["properties"]["state"] = json!({"enum":["queued","pending_approval","running","success","failed","unknown","timeout","cancelled"]});
            v["properties"]["result"] = json!({"type":"object"});
            v
        }
        "github_accounts_list" => {
            let mut v = object("run_mode sso_note", "accounts run_mode");
            let mut row = object(
                "account_id label auth_kind purpose github_login account_type private_repos_access:b allow_delete unattended_ready:b verified_at:i?",
                "account_id label auth_kind allowed_levels",
            );
            row["properties"]["allowed_levels"] = array(json!({"type":"string","enum":["read","write"]}));
            row["properties"]["orgs"] = array(json!({"type":"string"}));
            row["properties"]["scopes"] = array(json!({"type":"string"}));
            row["properties"]["repo_allowlist"] = array(json!({"type":"string"}));
            v["properties"]["accounts"] = array(row);
            v
        }
        "github_repos_list" => {
            let mut v = object(
                "account_id account_label auth_kind total_returned:i total_matched:i page:i per_page:i has_more:b rate_limit_remaining:i? untrusted:b",
                "account_id repos total_returned",
            );
            v["properties"]["repos"] = array(object(
                "id:i? name full_name owner owner_type private:b visibility default_branch:s? description:s? html_url:s? language:s? archived:b disabled:b permissions:o? pushed_at:s? updated_at:s?",
                "name full_name private",
            ));
            v
        }
        "github_repo_get" => {
            let mut v = object(
                "account_id auth_kind owner repo full_name rate_limit_remaining:i? untrusted:b",
                "account_id owner repo full_name",
            );
            v["properties"]["metadata"] = json!({"type":"object"});
            v["properties"]["branches"] = array(object("name sha protected:b", "name"));
            v["properties"]["commits"] = array(object("sha short_sha message author:s? author_login:s? date:s?", "sha message"));
            v["properties"]["contents"] = json!({"type":"object"});
            v
        }
        "github_capabilities" => json!({"type":"object","properties":{"account_id":{"type":"string"},"operations":{"type":"array","items":{"type":"object"}},"untrusted":{"type":"boolean"}},"required":["account_id","operations"]}),
        "github_operation" => json!({"type":"object","properties":{"plan":{"type":"object"},"data":{},"meta":{"type":"object"},"untrusted":{"type":"boolean"}},"required":["untrusted"]}),
        "github_api_call" => {
            let mut v = object(
                "ok:b account_id auth_kind method path http_status:i truncated:b original_bytes:i returned_bytes:i rate_limit_remaining:i? untrusted:b",
                "ok account_id method path http_status",
            );
            v["properties"]["body"] = json!({});
            v
        }
        "hosts_list" => list("hosts", object("host_id name", "host_id name")),
        "fleet_status" => {
            let mut v = object("generated_at stale_after_secs:i", "hosts generated_at");
            v["properties"]["hosts"] = array(object(
                &format!(
                    "{FRESH} host_id name cpu_percent:n? mem_used_percent:n? disk_max_percent:n? net_rx_bps:n? net_tx_bps:n? containers_running:i? containers_total:i? docker_available:b? docker_status docker_error:s?"
                ),
                "host_id name freshness collection_status",
            ));
            v
        }
        "host_metrics" => {
            let mut v = object(
                &format!(
                    "{FRESH} host_id os_info uptime_secs:n? temperature_c:n? disk_read_bps:n? disk_write_bps:n? cpu_cores:i? cpu_percent:n? load1:n? load5:n? load15:n? mem_total_kb:i? mem_available_kb:i? mem_used_kb:i? mem_used_percent:n? swap_total_kb:i? swap_used_kb:i? swap_used_percent:n? net_rx_bps:n? net_tx_bps:n? docker_available:b docker_status docker_error:s? unavailable:o"
                ),
                "host_id sampled_at freshness collection_status",
            );
            v["properties"]["disks"] = array(object(
                "filesystem mount_point total_kb:i used_kb:i available_kb:i used_percent:n",
                "mount_point",
            ));
            v["properties"]["networks"] = array(object(
                "interface rx_bytes:i tx_bytes:i rx_bytes_per_sec:n? tx_bytes_per_sec:n?",
                "interface",
            ));
            v
        }
        "containers_list" => {
            let mut v = object(
                &format!("{FRESH} docker_available:b docker_status docker_error:s?"),
                "sampled_at docker_available containers",
            );
            v["properties"]["containers"] = array(object(
                "id short_id name image state status ports created_at cpu_percent:s? mem_usage:s? mem_percent:s? net_io:s? block_io:s? pids:s?",
                "id name state",
            ));
            v
        }
        "metrics_history" => {
            let mut v = object(
                &format!(
                    "{FRESH} page_sampled_at:s? page_age_secs:i? page_freshness from to next_cursor:s? representative_samples:i"
                ),
                "items aggregates",
            );
            v["properties"]["freshness"]["description"] =
                json!("Latest monitored host sample, independent of requested dates or cursor.");
            v["properties"]["page_freshness"]["description"] = json!(
                "Age classification of the newest item in this page. Missing for an empty page."
            );
            v["properties"]["items"] = array(object(
                "sampled_at source cpu:n? ram:n? disk:n? rx:n? tx:n? containers:i?",
                "sampled_at",
            ));
            v["properties"]["aggregates"] = json!({"type":"object","additionalProperties":object("min:n? max:n? avg:n? count:i","count min max avg")});
            v
        }
        "jobs_list" => list(
            "items",
            object("id:i kind status started:i finished:i?", "id status"),
        ),
        "incidents_list" => list(
            "items",
            object(
                "id:i metric severity message started_at resolved_at:s?",
                "id metric",
            ),
        ),
        "projects_list" => list(
            "items",
            object(
                "id type name project environment repo ref status last_backup:i?",
                "id type name",
            ),
        ),
        "releases_list" => list(
            "items",
            object(
                "id service_id:s? repo revision status created:i",
                "id status",
            ),
        ),
        "terminal_list" => list(
            "terminals",
            object(
                "terminal_id host_id host_name shared:b control_enabled:b shared_since:s? last_output_at:s? buffered_lines:i buffered_bytes:i",
                "terminal_id host_id",
            ),
        ),
        "terminal_tail" => {
            json!({"type":"object","required":["output"],"properties":{"output":object("terminal_id host_id host_name control_enabled:b shared_since:s? last_output_at:s? total_buffered_lines:i returned_lines:i output_redacted read_only_notice","terminal_id output_redacted")}})
        }
        "task_logs" => object(
            &format!("{OUTPUT} host_id tool request_id state result_locked:b"),
            "host_id tool request_id state result_locked stdout stderr truncated",
        ),
        "job_logs" => {
            let single = object(
                "job_id:i kind host_id:s? target status started:i finished:i? log stdout:s? stderr:s? exit_code:i? result_locked:b? filter:s? offset:i limit:i? total_lines:i returned_lines:i next_offset:i? has_more:b truncated:b total_bytes:i returned_bytes:i untrusted:b",
                "truncated total_bytes returned_bytes",
            );
            let mut v = single.clone();
            v["properties"]["count"] = json!({"type":"integer"});
            v["properties"]["items"] = array(single);
            v
        }
        "compose_list" => {
            let mut v = object(
                &format!("{OUTPUT} project_count:i"),
                "exit_code stdout stderr truncated projects",
            );
            let mut proj = object("name status state service_count:i?", "name status state");
            proj["properties"]["config_files"] = array(json!({"type":"string"}));
            v["properties"]["projects"] = array(proj);
            v
        }
        "container_logs" | "service_logs" => object(
            &format!("{OUTPUT} filter:s? offset:i limit:i? total_lines:i returned_lines:i next_offset:i? has_more:b"),
            "exit_code stdout stderr truncated",
        ),
        "server_diagnose" => object(
            &format!("{OUTPUT} docker_status filter:s?"),
            "exit_code stdout stderr truncated",
        ),
        "service_preview" => object(
            "id project revision fingerprint repo action service_id",
            "id project revision fingerprint repo service_id",
        ),
        "network_probe" => {
            let mut v = object(
                "host_id target_id untrusted:b probe ok:b family port:i record_type dns_ms:n dns_status total_ms:n error missing_command:s? tcp_ms:n? connection_success_pct:n verified:b not_before not_after tls_ms:n http_status:i ttfb_ms:n min_ms:n max_ms:n avg_ms:n deviation_ms:n deviation_kind loss_pct:n destination_loss_pct:n? responding_hops:i intermediate_loss_may_be_rate_limited:b",
                "host_id target_id probe ok total_ms",
            );
            v["properties"]["records"] = array(json!({"type":"string"}));
            v["properties"]["hops"] =
                array(object("hop:i address loss_pct:n avg_ms:n?", "hop address"));
            v
        }
        _ => {
            let mut v = object(
                "id key_id request_id host_id tool created:i finished:i? mode expires_at:i phase:s? priority:i queue_ms:i? child_job:i? svc:b result_locked:b next untrusted:b",
                "id request_id host_id tool status state created",
            );
            v["properties"]["status"] = json!({"enum":["pending","running","success","failed","unknown","expired","rejected"]});
            v["properties"]["state"] = json!({"enum":["queued","pending_approval","running","success","failed","unknown","timeout","cancelled"]});
            let mut r = object(
                &format!(
                    "{OUTPUT} outcome error message verified:b sent:b exit_verified:b terminal_id output_before:i content size:i offset:i limit:i bytes_read:i next_offset:i? eof:b cwd job:i job_id:i service_id host_id status async:b state project action"
                ),
                "",
            );
            r["properties"]["entries"] = array(object(
                "name path kind size:i permissions:i permissions_octal permissions_rwx uid:i? gid:i? modified_at:s?",
                "name path",
            ));
            v["properties"]["result"] = r;
            v
        }
    };
    schema["title"] = json!(name);
    schema
}
