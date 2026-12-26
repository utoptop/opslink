#!/usr/bin/env bash
set -euo pipefail
config=$(mktemp "$RUNNER_TEMP"/opslink.XXXXXXXX.toml)
printf '[server]\nbind="0.0.0.0:8080"\ndata_dir="/data"\n' > "$config"
chmod 644 "$config"
cid=$(docker run --rm -d --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,nodev --tmpfs /data:rw,uid=65532,gid=65532 \
  --mount "type=bind,source=$config,target=/etc/opslink/opslink.toml,readonly" \
  -p 127.0.0.1::8080 "$IMAGE")
trap 'docker stop --time 5 "$cid" >/dev/null || true' EXIT
[[ $(docker image inspect "$IMAGE" --format '{{.Architecture}} {{.Config.User}}') == "$ARCH 65532:65532" ]]
[[ $(docker exec "$cid" /usr/local/bin/aegis-ssh --version) == "OpsLink $VERSION $GITHUB_SHA" ]]
origin="http://$(docker port "$cid" 8080/tcp)"
curl --retry 6 --retry-all-errors --retry-delay 2 -fsS "$origin/api/v1/ready" | jq -e '.status=="ready"'
curl -fsS "$origin/api/v1/health" | jq -e --arg v "$VERSION" '.status=="ok" and .version==$v'
curl -fsS "$origin/" | grep -q OpsLink
docker exec "$cid" /usr/local/bin/aegis-ssh --healthcheck
