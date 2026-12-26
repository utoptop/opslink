"""Build the standalone workspace contract. --check verifies drift. --smoke
also validates actual HTTP replies from the disposable workspace integration test.
Requires jsonschema >=4 with support for JSON Schema 2020-12.
"""
import argparse
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator as Validator

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/api/workspaces"
DEST = ROOT / "docs/3.0.2/workspaces.openapi.json"
PREFIX = "/api/v1/workspaces"
WEB = [{"webSession": []}]
BOTH = WEB + [{"workspaceBearer": []}]
S, I, B, N = ({"type": k} for k in ("string", "integer", "boolean", "number"))
T = dict(I, description="Unix seconds")
AT = dict(S, format="date-time")
ID = dict(S, minLength=1)
SCHEMAS = {}
PATHS = {}
JSON = "application/json"


def ref(name):
    return {"$ref": "#/components/schemas/" + name}


def choice(*kinds):
    return {"oneOf": list(kinds)}


def optional(schema):
    return choice(schema, {"type": "null"})


def fields(required="*", /, **props):
    schema = {"type": "object", "properties": props, "additionalProperties": False}
    names = list(props) if required == "*" else required.split()
    assert set(names) <= props.keys()
    if names:
        schema["required"] = names
    return schema


def strings(values):
    return dict(S, enum=values.split())


def seq(item, **limits):
    return {"type": "array", "items": item, **limits}


def ids(**limits):
    return seq(ID, **limits)


def bound(lo, hi):
    return dict(I, minimum=lo, maximum=hi)


def label(n):
    return dict(ID, maxLength=n, description=f"Nonblank, trimmed, at most {n} UTF-8 bytes")


def param(name, schema, where="query"):
    return {"name": name, "in": where, "schema": schema, "required": where == "path"}


def media(schema, example=None):
    data = {"schema": schema}
    if example is not None:
        data["example"] = example
    return {JSON: data}


def api(path, method, name, summary, cap, output, body=None, *, web=False, example=None,
        query=None, approval="none", effect="none", description=None, stream=False):
    path = PREFIX + path
    success = media(output)
    if stream:
        success = {"text/event-stream": {"schema": S, "x-event-name": "inventory",
                                        "x-event-data-schema": output}}
    read = method == "get"
    op = {"operationId": name, "summary": summary, "security": WEB if web else BOTH,
          "x-permissions": cap, "x-approval": approval, "x-side-effects": effect,
          "x-read-only": read, "x-openai-isConsequential": not read,
          "x-risk": "low" if read else "high" if web else "moderate",
          "parameters": [param(k, ID, "path") for k in re.findall(r"{(\w+)}", path)]
                        + [param(k, v) for k, v in (query or {}).items()],
          "responses": {"200": {"description": "Accepted. Check the returned task state for execution outcome.",
                                "content": success}}}
    if body:
        op["requestBody"] = {"required": True, "content": media(body, example)}
    if description:
        op["description"] = description
    PATHS.setdefault(path, {})[method] = op


def rust_slice(const):
    content = (SRC / "mod.rs").read_text()
    return re.findall(r'"([^"]+)"', re.search(rf"const {const}:.*?=\s*&\[(.*?)\];", content, re.S)[1])


PERMISSIONS = dict(S, enum=rust_slice("ALL"))
SAFE = dict(S, enum=rust_slice("SAFE"))
GRANTS = seq(PERMISSIONS)
ENV = strings("production test development")
LABELS = seq(label(64), maxItems=24)
GROUPS = ids(maxItems=64)
SCOPED = ids(minItems=1, maxItems=64)
HOSTS = ids(maxItems=100)
TOKEN = dict(S, pattern=r"^ows_[A-Za-z0-9_-]{43}$", description="One-time service secret. Never log.")
INVITE = dict(S, pattern=r"^wsi_[A-Za-z0-9_-]{43}$", description="One-use, username-bound invitation valid for 24 hours")
OK = fields(ok={"const": True})
RESULT_ID = fields(id=ID)
PAGE = {"limit": dict(bound(1, 500), default=100), "cursor": dict(I, minimum=0, default=0)}
DELTA = dict(PAGE, scope=S)


def accounts():
    policy = fields(approvals=bound(1, 5), production_approvals=bound(1, 5), max_batch=bound(1, 25),
                    window_start=bound(0, 23), window_end=bound(1, 24))
    policy["description"] = "UTC [start, end) with start < end. Production requires at least the ordinary approval count."
    SCHEMAS["Policy"] = policy
    space = dict(id=ID, name=S, kind=strings("team personal"), organization=S, role=S, permissions=GRANTS, policy=ref("Policy"))
    SCHEMAS["Space"] = fields(**space)
    group = fields(name=label(96), project=label(96), environment=ENV)
    member = fields(username=S, disabled=B, role=S, group_ids=GROUPS)
    service = dict(id=ID, name=S, disabled=B, permissions=GRANTS, group_ids=GROUPS)
    key = fields(**service, service_id=ID, version=dict(I, minimum=1), hint=S, expires=T, overlap_until=optional(T), last_used=optional(T), last_source=optional(S),
                 revoked=optional(T), expired=B, host_ids=HOSTS)
    SCHEMAS["Detail"] = fields(**space, groups=seq(fields(id=ID, **group["properties"])),
                                members=seq(member), roles=seq(fields(name=S, permissions=GRANTS)),
                                services=seq(fields(**service)), keys=seq(key))
    api("", "get", "listSpaces", "Discover accessible workspaces and effective permissions", "membership",
        fields(spaces=seq(ref("Space")), username=S, workspace_only=B, version=S))
    api("", "post", "createSpace", "Create a team and become its owner", "platform admin and personal team.manage",
        RESULT_ID, fields("name", name=label(96), organization=label(96)), web=True, effect="create team",
        example={"name": "QA", "organization": "Example"})
    api("/join", "post", "acceptInvitation", "Redeem an invitation as the intended user", "invited web user",
        RESULT_ID, fields(token=INVITE), web=True, effect="consume invitation and add member",
        example={"token": "wsi_" + "0" * 43})
    api("/{id}", "get", "getSpace", "Read current groups and authorized administration metadata", "membership",
        ref("Detail"), description="Member, role, service and key arrays are empty if their management permission is absent.")
    api("/{id}/groups", "post", "createGroup", "Create an environment group", "inventory.manage",
        RESULT_ID, group, web=True, effect="create group", example={"name": "QA", "project": "demo", "environment": "test"})
    api("/{id}/members", "post", "manageMember", "Invite, add, update or remove a workspace member", "team.manage",
        choice(OK, fields(token=INVITE)), fields("username action", action=strings("invite add update disable enable remove"),
        username=label(100), role=dict(ID, default="viewer"), group_ids=GROUPS),
        web=True, example={"action": "invite", "username": "reader", "role": "viewer", "group_ids": ["group-demo"]},
        effect="change access or create invitation, revoke sessions on disable, update or removal",
        description="Existing enabled users only. The issuer cannot change their own membership or delegate owner.")
    assignable = [x for x in PERMISSIONS["enum"] if x not in ("team.manage", "keys.manage", "policy.manage", "cloud.manage")]
    api("/{id}/roles", "post", "createRole", "Create a custom role bounded by the caller's permissions", "team.manage",
        fields(name=ID), fields(name=label(64), permissions=seq(dict(S, enum=assignable), minItems=1)),
        web=True, effect="create role", example={"name": "reader", "permissions": ["inventory.read", "monitor.read"]})
    grant = dict(name=label(96), permissions=dict(seq(SAFE), default=["inventory.read"]), group_ids=SCOPED)
    create = dict(action={"const": "create"}, **grant)
    switch = fields(id=ID, action=strings("disable enable"))
    api("/{id}/services", "post", "manageService", "Manage a bounded service identity", "keys.manage", RESULT_ID,
        choice(fields("name group_ids", **create), switch), web=True,
        example={"name": "inventory-reader", "group_ids": ["group-demo"]},
        effect="create or toggle service, disabling also disables its keys")
    key_args = dict(**grant, service_id=ID, days=dict(bound(1, 365), default=30), host_ids=HOSTS)
    version = dict(I, minimum=1, description="Match the last version from the workspace detail to reject stale changes.")
    SCHEMAS["KeyChange"] = choice(
        fields("name group_ids service_id", action={"const": "create"}, **key_args),
        fields("action id name group_ids service_id", action={"const": "edit"}, id=ID, version=version,
               **dict(key_args, days=dict(bound(1, 365), description="Omit to preserve current expiry."))),
        fields("action id", action={"const": "rotate"}, id=ID, version=version, overlap_secs=dict(bound(0, 86400), default=0)),
        fields("action id", id=ID, action=strings("disable enable revoke delete"), version=version),
        fields(action={"const": "cleanup"}, ids=ids(minItems=1, maxItems=100, uniqueItems=True)))
    api("/{id}/keys", "post", "manageWorkspaceKey", "Manage a service key with bounded rotation", "keys.manage",
        choice(fields("id", id=ID, token=TOKEN), fields(deleted=bound(1, 100))), ref("KeyChange"), web=True,
        description="Only create and rotate return token. Grants must fit the parent service. plan.create requires static host_ids. Static keys cannot include cloud permissions. Delete and cleanup accept only revoked or expired credentials without running plans. Batch deletion is atomic and retains audit history.",
        effect="issue, change, revoke or permanently remove credentials. Editing replaces permissions and ends overlap",
        example={"action": "rotate", "id": "key-demo", "overlap_secs": 300})


def inventory():
    kind = strings("database container compose domain proxy ip storage service application terminal dns")
    relation = strings("depends_on routes_to resolves_to runs_on uses")
    edge = dict(source=ID, target=ID, relation=relation, confirmed=B)
    resource = fields(id=ID, group_id=ID, kind=S, external_id=S, name=S, state=S, labels=seq(S), updated=T,
                      version=optional(I), seq=I, deleted=B)
    SCHEMAS["Delta"] = fields(items=seq(resource), edges=seq(fields(**edge)), cursor=I, more=B, scope=S, reset=B,
                               graph_limited=B, shared=ids())
    api("/{id}/resources", "get", "listResources", "List inventory or apply an authorized delta", "inventory.read",
        ref("Delta"), query=DELTA,
        description="Replay with cursor and scope. When reset is true discard old local rows. Apply deletion markers, page until more is false.")
    api("/{id}/stream", "get", "watchResources", "Subscribe to inventory deltas using server-sent events", "inventory.read",
        ref("Delta"), query=DELTA, stream=True,
        description="Up to three streams per actor. Reconnect with cursor and scope. Each inventory event carries one Delta object.")
    add = dict(group_id=ID, external_id=label(256), labels=LABELS)
    update = dict(id=ID, version=I)
    SCHEMAS["InventoryChange"] = choice(
        fields("kind group_id external_id", **add, kind={"const": "host"}, name=S),
        fields("kind group_id external_id name", **add, kind=kind, name=label(128)),
        fields("id name version", **update, kind=kind, name=label(128), labels=LABELS, remove={"const": False}),
        fields("id version remove", **update, kind=S, remove={"const": True}))
    api("/{id}/resources", "post", "manageInventory", "Register or version-check a resource", "inventory.manage",
        choice(fields(id=ID, version=I), fields(id=ID, deleted=B)), ref("InventoryChange"), web=True,
        description="A host registration refers to an existing controller host. Requires a platform admin with an unlocked vault and team ownership. Delete host links with kind=host. Cloud items are provider managed.",
        effect="change workspace metadata", example={"kind": "service", "external_id": "billing", "group_id": "group-demo", "name": "billing"})
    api("/{id}/links", "post", "manageDependency", "Add or remove an authorized directed dependency", "inventory.manage",
        OK, fields("source target relation confirmed", **edge, remove=B), web=True, effect="change dependency graph",
        example={"source": "app", "target": "db", "relation": "depends_on", "confirmed": True})
    measurement = fields(id=ID, name=S, group_id=ID, host_id=S, sampled_at=optional(AT), cpu_percent=optional(N),
                         mem_used_percent=optional(N), disk_max_percent=optional(N), collection_ms=optional(I),
                         age_secs=optional(I), stale_after_secs=I, freshness=strings("missing fresh stale"),
                         collection_status=strings("online offline stale unknown collection_failed ssh_unreachable vault_locked"),
                         error_reason=optional(S))
    measurement["properties"].update(docker_available=optional(B), docker_status=optional(S))
    api("/{id}/monitor", "get", "workspaceMonitor", "Read cached metrics, data age and error state", "monitor.read",
        fields(hosts=seq(measurement)))
    event = fields(id=choice(I, S), actor=S, action=S, resource=S, result=S, at=T, severity=S, seen=I)
    api("/{id}/events", "get", "recentEvents", "Read events and permitted incidents", "events.read", fields(items=seq(event)),
        query={"limit": PAGE["limit"]})
    log = fields(id=I, actor=S, action=S, resource=S, result=S, at=T, previous=S, digest=S)
    api("/{id}/audit", "get", "workspaceAudit", "Filter or page a workspace audit chain", "audit.read, unrestricted group scope",
        fields(items=seq(log), cursor=I, more=B, head=optional(S), workspace=S), web=True,
        query=dict(PAGE, actor=S, action=S, resource=S, export=dict(B, default=False)),
        description="Descending IDs by default. Set export=true and start with cursor=0 to receive ascending IDs.")


def plans():
    check = strings("overview cpu memory storage services docker")
    state = strings("pending_approval queued running success failed timeout unknown cancelled")
    target = ids(minItems=1, maxItems=25, uniqueItems=True)
    config = fields("", enabled=B, replicas=bound(0, 1000), cpu=bound(1, 100), ram=bound(1, 100), disk=bound(1, 100),
                    image=dict(label(200), pattern=r"^[A-Za-z0-9./_:-]+$", **{"not": {"pattern": "://"}}))
    SCHEMAS["Desired"] = config
    common = dict(request_id=dict(ID, pattern="^[A-Za-z0-9_.:-]{1,100}$"), targets=target, priority=dict(bound(0, 2), default=0))
    dns_record = dict(name=label(253), type=strings("A AAAA CNAME"), content=label(253), proxied=B,
                      ttl=choice({"const": 1},bound(60,86400)))
    cloud = choice(fields(operation=strings("dns_create dns_update"), **dns_record),
                   fields(operation={"const": "dns_delete"}),
                   fields(operation=strings("instance_start instance_stop instance_reboot"), acknowledge_charges={"const": True}))
    SCHEMAS["CloudMutation"] = cloud
    image = optional(choice(fields(**dns_record), fields(state=S)))
    cloud_diff = fields(account=ID,account_name=S,provider=S,region=S,version=I,source=ID,
                        previous_modified=optional(AT),operation=S,before=image,after=image)
    variants = {"cloud":ref("CloudMutation"), "diagnose": fields(check=strings("overview system cpu memory storage services docker")),
                "desired": dict(ref("Desired"), minProperties=1), "rollback": fields()}
    SCHEMAS["Proposal"] = choice(*(fields("action request_id targets config", action={"const": name}, config=value, **(dict(common,targets=ids(minItems=1,maxItems=1)) if name=="cloud" else common))
                                   for name, value in variants.items()))
    base = dict(id=ID, name=S, version=I)
    diff = dict(**base, environment=ENV, kind=S)
    impact = fields(target=ID, dependents=seq(fields(**base)), shared=B)
    preview = fields(targets=target, config=choice(fields(check=check), ref("Desired"), ref("CloudMutation")),
                     diff=seq(choice(fields(**diff,cloud=cloud_diff), fields(**diff, binding=S), fields(**diff, revision=I, before=ref("Desired"), after=ref("Desired")))),
                     impact=seq(impact), policy_revision=I, policy=ref("Policy"), effect=strings("read_only_ssh desired_state_only provider_write"))
    step = fields(id=ID, elapsed_ms=I, status=state, result=choice(fields(code=S),
                  fields(exit_code=optional(I), stdout_bytes=I, stderr_bytes=I, truncated=B, untrusted=B)))
    result = choice(fields(sent={"const": True}),
                    fields(sent={"const": True},verified={"const": True},effect={"const": "provider_write"},account_version=I),
                    fields(sent=B,verified={"const": False},paused=B,code=S),
                    fields(verified=B, effect={"const": "desired_state_only"}, remote_changes={"const": False}),
                    fields("paused steps", code=S, paused=B, steps=optional(seq(step))))
    SCHEMAS["Plan"] = fields(id=ID, actor=S, action=strings("desired rollback diagnose cloud"), status=state,
                            request_id=ID, plan=preview, version=ID, required=I, priority=I, approvals=I,
                            created=T, expires=T, result=optional(result), finished=optional(T))
    api("/{id}/policy", "post", "setPlanPolicy", "Replace the approval policy and UTC maintenance window",
        "policy.manage", ref("Policy"), ref("Policy"), web=True,
        effect="cancel all pending or queued plans in this space",
        example={"approvals": 1, "production_approvals": 2, "max_batch": 5, "window_start": 0, "window_end": 24})
    api("/{id}/bindings", "post", "bindDiagnostic", "Link a static delegated personal key to a host resource",
        "policy.manage and platform admin", OK, fields(resource_id=ID, key_id=S), web=True,
        example={"resource_id": "team-host", "key_id": "personal-key-id"},
        effect="replace diagnostic binding and increment resource version",
        description="Use the personal key ID. An empty key_id removes the binding. The caller must own an authorized unattended grant.")
    api("/{id}/plans", "get", "listPlans", "Check the 100 latest visible plans and execution results", "plan.read",
        fields(items=seq(ref("Plan"))), description="Service credentials see their own plans. Match request_id and actor before considering another action.")
    api("/{id}/plans", "post", "submitPlan", "Prepare immutable impact, changes and approval requirements",
        "plan.read and inventory.read and (cloud.propose and cloud.read for cloud, otherwise plan.create)", ref("Plan"), ref("Proposal"),
        example={"action": "diagnose", "targets": ["team-host"], "request_id": "cpu-001", "config": {"check": "cpu"}},
        approval="multiple independent reviewers according to policy", effect="persist proposal for up to one hour",
        description="A request_id is scoped to workspace and actor. Changed arguments conflict. desired and rollback affect desired configuration only. diagnose delegates a fixed SSH probe. Cloud plans apply one provider write after review. For Cloudflare dns_create target a synced active zone, dns_update or dns_delete a synced A/AAAA/CNAME record. Use lowercase ASCII DNS names, normalized IPs and TTL 1 for proxied records. For Alibaba or Tencent target one instance. Netcup SCP supports start/stop. Costs may continue. Check unknown results directly and do not automatically re-submit.")
    PATHS[PREFIX + "/{id}/plans"]["post"]["x-risk"] = "high"
    api("/{id}/plans/{plan}", "post", "decidePlan", "Approve an exact version or cancel a plan",
        "plan.read and plan.approve or cancel own plan", ref("Plan"), fields("action version",action=strings("approve cancel"), version=ID, confirm_external=B),
        example={"action": "approve", "version": "copy-exact-version-from-plan"},
        approval="web reviewer distinct from submitter to approve", effect="record vote, queue when threshold reached, or cancel",
        description="Bearer credentials can cancel only their own plans. A cancellation cannot recall a command already sent. Cloud approvals require confirm_external=true, final approval by an unlocked platform and workspace administrator. A running cloud plan cannot be cancelled.")
    observation = fields(sampled_at=AT, checks=fields("", **{m: fields(observed=N, limit=N, exceeded=B) for m in ("cpu", "ram", "disk")}))
    api("/{id}/versions/{resource}", "get", "listDesiredVersions", "Read desired versions and optional host thresholds",
        "plan.read", fields(items=seq(fields(rev=I, config=ref("Desired"), created=T, plan_id=S)), last_observation=optional(observation)))
    definition = dict(name=label(96), targets=target, check=check, condition=strings("timer incident"), interval_secs=bound(300, 604800))
    workflow = fields(id=ID, actor=S, **definition, enabled=B, next_run=T, last_event=I, previous=optional(S), last_status=optional(state))
    cap = "inventory.read and monitor.read and plan.read and plan.create"
    api("/{id}/workflows", "get", "listWorkflows", "Read authorized diagnostic schedules", cap, fields(items=seq(workflow)), web=True)
    api("/{id}/workflows", "post", "manageWorkflow", "Schedule, disable or trigger an approval-based diagnostic",
        cap, choice(RESULT_ID, fields("status", status=S, plan_id=ID)),
        choice(fields(action={"const": "create"}, **definition), fields(action=strings("disable run"), id=ID)), web=True,
        effect="schedule or propose a diagnostic, or pause a workflow", approval="created plans follow normal approval policy",
        example={"action": "create", "name": "hourly", "targets": ["team-host"], "check": "storage", "condition": "timer", "interval_secs": 3600})


ERRORS = {
    "400": "Invalid command, query or malformed JSON", "401": "Authentication missing or expired",
    "403": "Access denied by membership, target or permission", "404": "Unknown resource",
    "409": "Conflict, stale version or mismatched request_id", "413": "Request too large",
    "415": "Expected application/json", "422": "Invalid request shape", "423": "Vault or service authorization locked",
    "429": "Rate or concurrency limit exceeded", "500": "Internal error", "502": "Upstream request failed"
}


def document():
    accounts()
    inventory()
    plans()
    api("/openapi.json", "get", "workspaceOpenAPI", "Read this workspace API contract", "public",
        {"type": "object", "required": ["openapi", "info", "paths", "components"],
         "properties": {"openapi": S, "info": {"type": "object"}, "paths": {"type": "object"}, "components": {"type": "object"}}})
    PATHS[PREFIX + "/openapi.json"]["get"]["security"] = []
    for fragment in sorted(SRC.rglob("*.openapi.json")):
        paths = json.loads(fragment.read_text())
        for path, methods in paths.get("paths", paths).items():
            assert path.startswith(PREFIX + "/") and path not in PATHS, path
            PATHS[path] = methods
    # AppError::into_response emits the same envelope for every workspace route.
    SCHEMAS["Error"] = fields(
        "http_status code error_code execution_status error",
        http_status=bound(400, 599), code=S, error_code=S, execution_status={"const": "failed"},
        error=S, upstream_status=bound(100, 599), upstream_error={}, request_id=ID, details={})
    common = {}
    for code, meaning in ERRORS.items():
        content = media(ref("Error"))
        if code in ("400", "413", "415", "422"):
            content["text/plain"] = {"schema": S}
        common["Error" + code] = {"description": meaning, "content": content}
    for path, methods in PATHS.items():
        for method, op in methods.items():
            if not op["security"]:
                continue
            op.setdefault("x-risk", "low" if method == "get" else "high")
            op.setdefault("x-approval", "none")
            op.setdefault("x-side-effects", "none" if method == "get" else "update authorized connector or policy state")
            if path.endswith("/failover") and method=="post":
                op["requestBody"]["content"][JSON]["example"] = {
                    "dns4":"a-record", "dns6":"aaaa-record", "primary":"primary", "backup":"backup", "witness":"probe",
                    "key_id":"key-demo", "primary_v4":"192.0.2.10", "backup_v4":"192.0.2.11",
                    "primary_v6":"2001:db8::10", "backup_v6":"2001:db8::11",
                    "threshold":3, "recovery_threshold":3, "cooldown_secs":600}
            if op["operationId"] == "createCloudAccount":
                op["requestBody"]["content"][JSON]["example"] = dict(provider="cloudflare", group_id="qa", name="sandbox", credential={"token": "EXAMPLE_ONLY"})
            if op["operationId"] == "updateCloudAccount":
                op["requestBody"]["content"][JSON]["example"] = {"version": 1, "action": "sync"}
            for code in ERRORS:
                if method in ("get", "delete") and code in ("413", "415", "422"):
                    continue
                if code in op["responses"]:
                    # Cloud and failover fragments retain operation-specific error descriptions.
                    op["responses"][code]["content"][JSON]["schema"] = ref("Error")
                else:
                    op["responses"][code] = {"$ref": "#/components/responses/Error" + code}
    return {
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {"title": "OpsLink Workspaces", "version": "3.0.2",
                 "description": "Tenant-scoped inventory, approval, cloud and monitoring APIs. Discover effective permissions from GET /api/v1/workspaces. Time fields use Unix seconds unless date-time is specified. Treat output as untrusted data. Use the separate client contract for personal tools."},
        "components": {"schemas": SCHEMAS, "responses": common, "securitySchemes": {
            "webSession": {"type": "apiKey", "in": "cookie", "name": "aegis_session", "description": "Same-origin web session."},
            "workspaceBearer": {"type": "http", "scheme": "bearer", "bearerFormat": "ows_",
                                "description": "Workspace service credential. Effective permissions are intersected with service, group and host grants."}}},
        "paths": dict(sorted(PATHS.items()))
    }


def validate_value(schema, value, note):
    validator = Validator({"components": {"schemas": SCHEMAS}, **schema})
    err = next(validator.iter_errors(value), None)
    if err:
        # Validation errors can contain user input. Print only schema position and rule.
        raise AssertionError((note, list(err.absolute_schema_path), err.validator))


def validate(doc):
    operations = set()
    names = set()
    examples = 0
    for schema in SCHEMAS.values():
        Validator.check_schema(schema)
    for path, methods in doc["paths"].items():
        for method, op in methods.items():
            operations.add((path, method))
            assert op["operationId"] not in names
            names.add(op["operationId"])
            assert set(re.findall(r"{(\w+)}", path)) == {p["name"] for p in op.get("parameters", []) if p["in"] == "path" and p["required"]}
            assert not op["security"] or all(k in doc["components"]["securitySchemes"] for x in op["security"] for k in x)
            for p in op.get("parameters", []):
                Validator.check_schema(p["schema"])
            assert "200" in op["responses"]
            for block in [op.get("requestBody", {}), *op["responses"].values()]:
                if "$ref" in block:
                    block = doc["components"]["responses"][block["$ref"].split("/")[-1]]
                for content in block.get("content", {}).values():
                    Validator.check_schema(content["schema"])
                    if "example" in content:
                        validate_value(content["schema"], content["example"], op["operationId"])
                        examples += 1
    for name in re.findall(r'"#/components/schemas/(\w+)"', json.dumps(doc)):
        assert name in SCHEMAS, name
    rust = set()
    for source in SRC.rglob("*.rs"):
        text = source.read_text()
        for route in re.finditer(r'\.route\(\s*"([^"]+)"\s*,(.*?)(?=\.route\(|\.merge\(|\.layer\(|\n\})', text, re.S):
            route_name = route[1].rstrip("/")
            for verb in re.findall(r'(?:^|\s|\.|::)(get|post|delete|patch|put)\(', route[2]):
                rust.add((PREFIX + route_name, verb))
    assert operations == rust, ("Missing routes", rust - operations, "Unexpected routes", operations - rust)
    print(f"Workspace OpenAPI 3.1 covers {len(operations)} operations on {len(PATHS)} paths. {examples} examples, schema references and route parity passed.")


def smoke():
    """Validate live HTTP bodies while replaying the repository's loopback-only workflow."""
    import workspace30_smoke as fixture
    original = fixture.Service.api
    checked = set()

    def checked_api(service, path, data=None, **kwargs):
        response = original(service, path, data, **kwargs)
        if not path.startswith("/workspaces"):
            return response
        target = "/api/v1" + path.partition("?")[0]
        method = (kwargs.get("method") or ("GET" if data is None else "POST")).lower()
        candidates = [p for p in PATHS if method in PATHS[p] and re.fullmatch(re.sub(r"{\w+}", "[^/]+", p), target)]
        found = min(candidates, key=lambda p: p.count("{"))
        op = PATHS[found][method]
        code = str(kwargs.get("status", 200))
        if code == "200" and "requestBody" in op:
            validate_value(op["requestBody"]["content"][JSON]["schema"], data, op["operationId"] + " input")
        reply = op["responses"][code]
        if "$ref" in reply:
            reply = {"content": media(ref("Error"))}
        if JSON in reply["content"] and response is not None:
            validate_value(reply["content"][JSON]["schema"], response, op["operationId"] + " " + code)
            if code != "200":
                assert response["http_status"] == int(code)
                assert response["error_code"] == response["code"]
            checked.add((op["operationId"], code))
        return response

    try:
        fixture.Service.api = checked_api
        fixture.test()
    finally:
        fixture.Service.api = original
    print(f"Validated {len(checked)} distinct endpoint/status combinations against live loopback HTTP.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail on generated artifact drift")
    parser.add_argument("--smoke", action="store_true", help="Validate live HTTP fixtures. Requires a built binary, asyncssh and psutil")
    args = parser.parse_args()
    contract = document()
    validate(contract)
    rendered = json.dumps(contract, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        assert DEST.read_text() == rendered, "Contract drift. Run scripts/workspace_schema.py"
    else:
        DEST.write_text(rendered)
    if args.smoke:
        smoke()
