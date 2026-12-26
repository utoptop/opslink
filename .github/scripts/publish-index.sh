#!/usr/bin/env bash
# Run only for a checked-out release tag, after the platform scans have passed.
set -Eeuo pipefail
# Surface the failing check in GitHub annotations without echoing commands or tokens.
trap 'echo "::error::Image promotion failed at publish-index.sh line $LINENO (exit $?)" >&2' ERR
[[ "$GITHUB_REF" == "refs/tags/v$VERSION" && "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
identity="https://github.com/$GITHUB_WORKFLOW_REF"
stage="candidate-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
tags=("$VERSION" "sha-$GITHUB_SHA")

digest_of() {
  docker buildx imagetools inspect --format '{{json .Manifest}}' "$1" |
    jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))'
}

# Require precisely one image and a matching BuildKit attestation
# per platform. Both predicates must be in that subject's manifest.
verify_index() {
  local repo="$1" digest="$2" index arch subject attestation
  index=$(docker buildx imagetools inspect --raw "$repo@$digest")
  jq -e '.schemaVersion == 2 and (.manifests | length == 4)' <<< "$index" >/dev/null
  for arch in amd64 arm64; do
    subject=$(jq -er --arg arch "$arch" '
      [.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)]
      | select(length==1) | .[0].digest' <<< "$index")
    [[ "$subject" =~ ^sha256:[0-9a-f]{64}$ ]]
    attestation=$(jq -er --arg subject "$subject" '
      [.manifests[] | select(.annotations["vnd.docker.reference.type"]=="attestation-manifest"
        and .annotations["vnd.docker.reference.digest"]==$subject)]
      | select(length==1) | .[0].digest' <<< "$index")
    [[ "$attestation" =~ ^sha256:[0-9a-f]{64}$ ]]
    docker buildx imagetools inspect --raw "$repo@$attestation" |
      jq -e '[.layers[] | .annotations["in-toto.io/predicate-type"] // ""] |
        any(. == "https://spdx.dev/Document") and any(startswith("https://slsa.dev/provenance/"))' >/dev/null
  done
}

verify_signature() {
  cosign verify --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$1" >/dev/null
}

case "$1" in
  ghcr)
    repo="$GHCR"
    amd64=$(cat "$RUNNER_TEMP/digests/amd64.txt")
    arm64=$(cat "$RUNNER_TEMP/digests/arm64.txt")
    [[ "$amd64" =~ ^sha256:[0-9a-f]{64}$ && "$arm64" =~ ^sha256:[0-9a-f]{64}$ && "$amd64" != "$arm64" ]]
    docker buildx imagetools create -t "$repo:$stage" "$repo@$amd64" "$repo@$arm64"
    digest=$(digest_of "$repo:$stage")
    ;;
  hub)
    # Re-running just this job reuses the exact signed GHCR index.
    repo="$HUB"
    digest="${SOURCE_DIGEST:?Missing GHCR digest}"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
    verify_signature "$GHCR@$digest"
    for tag in "${tags[@]}"; do
      [[ $(digest_of "$GHCR:$tag") == "$digest" ]]
    done
    docker buildx imagetools create --prefer-index=false -t "$repo:$stage" "$GHCR@$digest"
    [[ $(digest_of "$repo:$stage") == "$digest" ]]
    ;;
  *) exit 2 ;;
esac

[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
verify_index "$repo" "$digest"
cosign sign --yes "$repo@$digest"
verify_signature "$repo@$digest"

# Validate both destinations before creating either. A registry error other
# than an absent tag must fail closed. Keep registry-side immutability enabled.
missing=()
for tag in "${tags[@]}"; do
  if existing=$(digest_of "$repo:$tag" 2>"$RUNNER_TEMP/inspect.err"); then
    if [[ "$existing" != "$digest" ]]; then
      echo "::error::Release tag $repo:$tag already references a different digest"
      exit 1
    fi
  elif grep -Eqi 'manifest unknown|manifest_unknown|: not found$' "$RUNNER_TEMP/inspect.err"; then
    missing+=("$tag")
  else
    cat "$RUNNER_TEMP/inspect.err" >&2
    exit 1
  fi
done
for tag in "${missing[@]}"; do
  docker buildx imagetools create --prefer-index=false -t "$repo:$tag" "$repo@$digest"
done
for tag in "${tags[@]}"; do
  [[ $(digest_of "$repo:$tag") == "$digest" ]]
done
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
printf '## OpsLink %s\nCommit `%s`\n\n- `%s@%s`\n' "$VERSION" "$GITHUB_SHA" "$repo" "$digest" >> "$GITHUB_STEP_SUMMARY"
