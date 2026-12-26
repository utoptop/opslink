#!/usr/bin/env python3
"""Local stdio adapter for OpsLink's Streamable HTTP JSON responses.

Requires Python 3.10+. The parent must supply OPSLINK_MCP_URL and
OPSLINK_API_KEY. No redirects, proxy inheritance, request replay or logs of
credentials and remote data. One line in, at most one JSON-RPC line out.
"""
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "io.modelcontextprotocol/protocolVersion"
MAX_REQUEST = 1024 * 1024
MAX_REPLY = 8 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def config():
    raw = os.environ.get("OPSLINK_MCP_URL", "")
    key = os.environ.get("OPSLINK_API_KEY", "")
    try:
        url = urllib.parse.urlsplit(raw)
        local = url.hostname in {"localhost", "127.0.0.1", "::1"}
        valid = (
            url.hostname and url.port != 0 and url.username is None
            and url.path in ("/mcp", "/api/v1/client/mcp") and not url.query and not url.fragment
            and re.fullmatch(r"[!-~]+", raw) and "\\" not in raw
            and (url.scheme == "https" or (url.scheme == "http" and local))
        )
    except ValueError:
        valid = False
    if not valid or not re.fullmatch(r"olk_[A-Za-z0-9._~-]{1,512}", key):
        sys.exit("Set OPSLINK_MCP_URL and OPSLINK_API_KEY. Use HTTPS, or HTTP on loopback only.")
    return raw, key


def error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def token(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_./-]{1,128}", value):
        raise ValueError("invalid RPC header")
    return value


def exchange(client, url, key, session, msg):
    method = token(msg.get("method"))
    params = msg.get("params", {})
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        raise ValueError("invalid params")
    meta = params.get("_meta", {})
    # This one-request/one-reply adapter cannot multiplex SSE notifications.
    # Suppress the optional progress request, preserving all other metadata.
    if "progressToken" in meta:
        meta = {k: v for k, v in meta.items() if k != "progressToken"}
        msg = {**msg, "params": {**params, "_meta": meta}}
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": "Bearer " + key,
    }
    if method != "initialize" and session.get("id"):
        headers["Mcp-Session-Id"] = session["id"]
    if VERSION in meta:
        headers["MCP-Protocol-Version"] = token(meta[VERSION])
        headers["Mcp-Method"] = method
        if method in ("tools/call", "prompts/get"):
            headers["Mcp-Name"] = token(params.get("name"))
    elif session.get("version") and method != "initialize":
        headers["MCP-Protocol-Version"] = session["version"]
    payload = json.dumps(msg, separators=(",", ":"), allow_nan=False).encode()
    req = urllib.request.Request(url, data=payload, headers=headers)
    try:
        response = client.open(req, timeout=50)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        if response.status == 202 and "id" not in msg:
            return None
        if response.headers.get_content_type() != "application/json":
            if response.status >= 400:
                return error(msg.get("id"), -32000, f"OpsLink HTTP {response.status}")
            raise ValueError("non-JSON reply")
        raw = response.read(MAX_REPLY + 1)
        if len(raw) > MAX_REPLY:
            raise ValueError("response too large")
        reply = json.loads(raw)
        if response.status >= 400 and isinstance(reply, dict) and "jsonrpc" not in reply:
            code = str(reply.get("code", "HTTP_ERROR"))
            detail = str(reply.get("error", "Request failed")).replace(key, "[redacted]")
            detail = re.sub(r"(?i)(?:bearer\s+|o(?:lk|ws)_)[A-Za-z0-9._~-]+", "[redacted]", detail)
            out = error(msg.get("id"), -32000, f"OpsLink HTTP {response.status}: {detail[:512]}")
            out["error"]["data"] = {"status":response.status,
                                    "code":code if re.fullmatch(r"[A-Z0-9_]{1,64}",code) else "HTTP_ERROR"}
            return out
    if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
            or reply.get("id") != msg.get("id") or ("error" in reply) == ("result" in reply)):
        raise ValueError("invalid reply")
    if method == "initialize" and isinstance(reply.get("result"), dict):
        version = token(reply["result"].get("protocolVersion"))
        sid = response.headers.get("Mcp-Session-Id")
        session.update(version=version, id=token(sid) if sid else None)
    return reply


def main():
    url, key = config()
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    session = {}
    while line := sys.stdin.buffer.readline(MAX_REQUEST + 1):
        if len(line) > MAX_REQUEST:
            sys.exit("OpsLink MCP input too large")
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            print(json.dumps(error(None, -32700, "Parse error")), flush=True)
            continue
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            print(json.dumps(error(None, -32600, "Invalid request")), flush=True)
            continue
        try:
            reply = exchange(client, url, key, session, msg)
            if "id" not in msg or reply is None:
                continue
            output = json.dumps(reply, separators=(",", ":"), allow_nan=False)
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            if "id" not in msg:
                continue
            output = json.dumps(error(msg["id"], -32000,
                                      "OpsLink request failed. Check operation status before retrying."))
        print(output, flush=True)


if __name__ == "__main__":
    main()
