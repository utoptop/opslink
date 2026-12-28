#!/usr/bin/env bash
# Called after verifying the signature, both platforms and the immutable tags.
# All publishers use the opslink-signed-release concurrency group.
set -euo pipefail
repo=${1:?Missing destination}
case "$repo" in
  ghcr.io/utoptop/opslink|docker.io/utoptop/opslink) ;;
  *) echo '::error::Unexpected image repository' >&2; exit 1 ;;
esac
stable='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ ! $VERSION =~ $stable ]]; then
  echo "Skipping latest for non-stable release $VERSION"
  exit 0
fi
[[ $RELEASE_SHA =~ ^[0-9a-f]{40}$ && $SOURCE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]

digest_of() {
  docker buildx imagetools inspect --format '{{json .Manifest}}' "$1" |
    jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))'
}

for tag in "$VERSION" "sha-$RELEASE_SHA"; do
  if [[ $(digest_of "$repo:$tag") != "$SOURCE_DIGEST" ]]; then
    echo "::error::$repo:$tag does not match the signed release" >&2
    exit 1
  fi
done

err=$(mktemp "$RUNNER_TEMP/latest.XXXXXXXX")
trap 'rm -f "$err"' EXIT
if old=$(digest_of "$repo:latest" 2>"$err"); then
  if [[ "$old" == "$SOURCE_DIGEST" ]]; then
    echo "$repo:latest already points to $VERSION ($old)"
    exit 0
  fi
  # Never let a delayed release (or a retry of a failed mirror) roll back
  # latest. Inspect the digest, not a moving tag, and require both labels.
  previous=$(docker buildx imagetools inspect --format '{{json .Image}}' "$repo@$old" |
    jq -er '[.["linux/amd64","linux/arm64"].config.Labels["org.opencontainers.image.version"]]
      | unique | select(length == 1) | .[0] | strings')
  if [[ ! $previous =~ $stable || $previous == "$VERSION" ]]; then
    echo "::error::Cannot safely replace $repo:latest at $old" >&2
    exit 1
  fi
  if [[ $(printf '%s\n' "$VERSION" "$previous" | LC_ALL=C sort -V | tail -1) == "$previous" ]]; then
    echo "Keeping newer $repo:latest ($previous)"
    exit 0
  fi
elif ! grep -Eqi 'manifest unknown|manifest_unknown|: not found$' "$err"; then
  cat "$err" >&2
  exit 1
fi

docker buildx imagetools create --prefer-index=false -t "$repo:latest" "$repo@$SOURCE_DIGEST"
if [[ $(digest_of "$repo:latest") != "$SOURCE_DIGEST" ]]; then
  echo "::error::Failed to verify $repo:latest after promotion" >&2
  exit 1
fi
echo "Verified $repo:latest at $VERSION ($SOURCE_DIGEST)"
