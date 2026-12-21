"""Export effective settings from a running 2.2 container to a NEW opslink.toml.

No shell or dotenv parsing. Run on the Docker host using Python 3.11+.
No values are written to stdout. Configure OAuth apps after migration.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

NAMES = {
    "server": {"bind":"AEGIS_BIND","data_dir":"AEGIS_DATA_DIR","log":"RUST_LOG","public_url":"OPSLINK_PUBLIC_URL"},
    "auth": {"secure_cookie":"AEGIS_SECURE_COOKIE","login_cache_secs":"OPSLINK_LOGIN_CACHE_SECS",
             "require_totp":"OPSLINK_REQUIRE_TOTP","session_ttl_secs":"AEGIS_SESSION_TTL_SECS","vault_idle_secs":"AEGIS_VAULT_IDLE_SECS"},
    "monitor": {"background_secs":"AEGIS_MONITOR_BG_SECS","websocket_secs":"AEGIS_MONITOR_WS_SECS",
                "retention_hours":"AEGIS_MONITOR_RETENTION_HOURS"},
    "backup": {"key":"OPSLINK_BACKUP_KEY"},
    "diagnostics":{"enabled":"OPSLINK_DIAGNOSTICS","targets":"OPSLINK_DIAGNOSTIC_TARGETS"},
    "agent":{"default_ai_mode":"OPSLINK_DEFAULT_AI_MODE"},
}
PREFIX = {"github":"GITHUB_SSO_", "google":"GOOGLE_", "cloudflare":"", "notifications":"",
          "inspection":"INSPECT_", "agent":"AGENT_"}

def convert(template, source):
    remaining={k:v for k,v in source.items() if v and (k.startswith(("AEGIS_","OPSLINK_")) or k=="RUST_LOG")}
    lines=[]
    section=""
    for line in template.splitlines():
        if line.startswith("["):
            section=line[1:-1]
        field=re.fullmatch(r"(?:# )?([a-z_]+) = (.*)",line)
        if field:
            name, example=field.groups()
            var=NAMES.get(section,{}).get(name) or "OPSLINK_"+PREFIX.get(section,"")+name.upper()
            if var in remaining:
                raw=remaining.pop(var)
                if example.startswith('"'):
                    token=json.dumps(raw,ensure_ascii=False)
                elif example.startswith(("true","false")):
                    if raw.lower() not in ("true","false","1","0","yes","no","on","off"):
                        raise ValueError(var)
                    token="true" if raw.lower() in ("true","1","yes","on") else "false"
                elif re.fullmatch(r'\d+(?:\.\d+)?',raw):
                    token=raw
                else:
                    raise ValueError(var)
                line=f"{name} = {token}"
        lines.append(line)
    for key,group in [("OPSLINK_DIAGNOSTIC_TARGETS","diagnostics.targets"),("OPSLINK_AGENT_MODEL_PRICES","agent.model_prices")]:
        if key not in remaining:
            continue
        def write_object(name, value):
            if not isinstance(value,dict):
                raise ValueError(key)
            lines.append(f"\n[{name}]")
            for k,v in value.items():
                if not isinstance(v,dict):
                    lines.append(json.dumps(k,ensure_ascii=False)+" = "+json.dumps(v,ensure_ascii=False,allow_nan=False))
            for k,v in value.items():
                if isinstance(v,dict):
                    write_object(name+"."+json.dumps(k,ensure_ascii=False),v)
        write_object(group,json.loads(remaining.pop(key)))
    if remaining:
        raise SystemExit("Unmapped settings. Review before switching: "+", ".join(sorted(remaining)))
    result="\n".join(lines)+"\n"
    tomllib.loads(result)
    return result

def export(container,template,target):
    payload=subprocess.check_output(["docker","inspect","--type=container","--format","{{json .Config.Env}}",container])
    source=dict(row.split("=",1) for row in json.loads(payload))
    try:
        contents=convert(template,source)
    except (ValueError,TypeError,OverflowError):
        raise SystemExit("Invalid previous settings. No configuration was written.") from None
    fd=os.open(target,os.O_EXCL | os.O_WRONLY | os.O_CREAT,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        f.write(contents)
        f.flush()
        os.fsync(f.fileno())
    print("Configuration exported. Check access for UID 65532 and run --check-config.")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("container")
    p.add_argument("output",type=Path)
    p.add_argument("--template",type=Path,default=Path(__file__).resolve().parents[1]/"opslink.toml.example")
    args=p.parse_args()
    export(args.container,args.template.read_text(),args.output)

