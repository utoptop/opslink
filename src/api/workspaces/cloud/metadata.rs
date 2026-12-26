//! Connector support only. Account access, approval and upstream IAM are checked separately.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ModeId {
    Cloudflare,
    NetcupCcp,
    NetcupScp,
    Aliyun,
    Tencent,
}
use ModeId::*;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Expiry {
    Optional,
    Required,
    WithToken,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ApiStyle {
    Rest,
    Action,
}

type Names = &'static [&'static str];

#[derive(Serialize)]
pub(super) struct Mode {
    pub id: ModeId,
    fields: Names,
    pub expiry: Expiry,
    region_kind: &'static str,
    capabilities: Names,
    pub optional: Names,
    pub workspace_writes: Names,
    api_style: ApiStyle,
}

struct Provider {
    provider: &'static str,
    label: &'static str,
    modes: &'static [Mode],
}

const INSTANCE_WRITES: Names = &["instance_start", "instance_stop", "instance_reboot"];
const COMPUTE: Names = &["instances", "attached_networks"];
const KEY_PAIR: Names = &["key", "secret", "token?"];

const PROVIDERS: &[Provider] = &[
    Provider {
        provider: "cloudflare",
        label: "Cloudflare",
        modes: &[Mode {
            id: Cloudflare,
            fields: &["token"],
            expiry: Expiry::Optional,
            region_kind: "none",
            capabilities: &["zones", "dns"],
            optional: &["r2"],
            workspace_writes: &["dns_create", "dns_update", "dns_delete"],
            api_style: ApiStyle::Rest,
        }],
    },
    Provider {
        provider: "netcup",
        label: "Netcup CCP / SCP",
        modes: &[
            Mode {
                id: NetcupCcp,
                fields: &["customer", "key", "secret"],
                expiry: Expiry::Optional,
                region_kind: "domain",
                capabilities: &["dns"],
                optional: &[],
                workspace_writes: &[],
                api_style: ApiStyle::Action,
            },
            Mode {
                id: NetcupScp,
                fields: &["token"],
                expiry: Expiry::Required,
                region_kind: "scp",
                capabilities: &["scp_instances"],
                optional: &[],
                workspace_writes: &["instance_start", "instance_stop"],
                api_style: ApiStyle::Rest,
            },
        ],
    },
    Provider {
        provider: "aliyun",
        label: "Alibaba Cloud ECS",
        modes: &[Mode {
            id: Aliyun,
            fields: KEY_PAIR,
            expiry: Expiry::WithToken,
            region_kind: "region",
            capabilities: COMPUTE,
            optional: &["disks", "quota"],
            workspace_writes: INSTANCE_WRITES,
            api_style: ApiStyle::Action,
        }],
    },
    Provider {
        provider: "tencent",
        label: "Tencent Cloud CVM",
        modes: &[Mode {
            id: Tencent,
            fields: KEY_PAIR,
            expiry: Expiry::WithToken,
            region_kind: "region",
            capabilities: COMPUTE,
            optional: &["disks", "balance", "billing", "budgets"],
            workspace_writes: INSTANCE_WRITES,
            api_style: ApiStyle::Action,
        }],
    },
];

pub(super) fn mode(provider: &str, region: &str) -> AppResult<&'static Mode> {
    PROVIDERS
        .iter()
        .find(|p| p.provider == provider)
        .and_then(|p| {
            p.modes.iter().find(|m| match m.id {
                NetcupCcp => region != "scp",
                NetcupScp => region == "scp",
                _ => true,
            })
        })
        .ok_or_else(bad)
}

pub(super) fn providers() -> Value {
    Value::Array(
        PROVIDERS
            .iter()
            .map(|p| {
                // Preserve the original first-mode fields and provider-wide inventory for old clients.
                json!({
                    "provider":p.provider, "label":p.label, "fields":p.modes[0].fields,
                    "capabilities":p.modes.iter().flat_map(|m| m.capabilities).collect::<Vec<_>>(),
                    "optional":p.modes.iter().flat_map(|m| m.optional).collect::<Vec<_>>(),
                    "capability_scope":"implementation", "modes":p.modes,
                })
            })
            .collect(),
    )
}
