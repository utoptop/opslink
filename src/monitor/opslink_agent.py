#!/usr/bin/env python3
"""OpsLink push-only Linux/macOS agent. Needs Python 3.8+, no incoming port."""
import argparse
import json
import os
from pathlib import Path
import random
import subprocess
import time
import urllib.error
import urllib.request
import urllib.parse

SAMPLE = __OPSLINK_SAMPLE__


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def collect(probe=False):
    started = time.monotonic()
    # The fixed sampler and Docker CLI do not need the reporter's credentials.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "TMPDIR") if k in os.environ}
    result = subprocess.run(["/bin/sh", "-c", SAMPLE], env=env, capture_output=True, timeout=25, check=True)
    if len(result.stdout) > 1024 * 1024:
        raise ValueError("sample too large")
    return json.dumps({
        "version": "__OPSLINK_VERSION__", "probe": probe,
        "collection_ms": round((time.monotonic() - started) * 1000),
        "sample": result.stdout.decode("utf-8", "replace"),
    }).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--probe", action="store_true", help="Validate the endpoint without activating enrollment")
    args = parser.parse_args()
    if args.probe and not args.once:
        parser.error("--probe requires --once")
    url = os.environ["OPSLINK_URL"].rstrip("/")
    host = urllib.parse.urlsplit(url)
    if host.scheme != "https" and not (host.scheme == "http" and (
        host.hostname in ("localhost", "127.0.0.1", "::1") or os.getenv("OPSLINK_TRUSTED_HTTP") == "1")):
        raise SystemExit("HTTPS required outside loopback unless explicitly using a trusted tunnel")
    file = os.getenv("OPSLINK_TOKEN_FILE")
    token = (Path(file).read_text() if file else os.environ["OPSLINK_TOKEN"]).strip()
    if len(token) != 52 or not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in token):
        raise SystemExit("Missing agent token")
    client = urllib.request.build_opener(NoRedirect())
    delay = max(5, min(30, int(os.getenv("OPSLINK_INTERVAL", "15"))))
    failures = 0
    while True:
        try:
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            if os.getenv("CF_ACCESS_CLIENT_ID"):
                headers.update({"CF-Access-Client-Id": os.environ["CF_ACCESS_CLIENT_ID"],
                                "CF-Access-Client-Secret": os.environ["CF_ACCESS_CLIENT_SECRET"]})
            req = urllib.request.Request(url + "/api/v1/agent/push", data=collect(args.probe), headers=headers)
            with client.open(req, timeout=12) as response:
                if response.status != 204:
                    raise ValueError("unexpected response")
                setting = response.headers.get("X-OpsLink-Interval", "")
                wait = max(10, min(300, int(setting))) if setting.isascii() and setting.isdigit() and len(setting) <= 3 else delay
            if args.once:
                print("Sample accepted")
                return
            failures = 0
            time.sleep(wait)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print("Sample failed", type(exc).__name__, getattr(exc, "code", ""), flush=True)
            if args.once:
                raise SystemExit(1)
            failures += 1
            time.sleep(min(60, 2 ** min(6, failures)) + random.random())


if __name__ == "__main__":
    main()
