# Invoked by a dedicated SSH exec channel with positional arguments assembled
# only from a validated deployment record. The archive is sent on stdin.
set -eu
umask 077
unset TAR_OPTIONS GZIP
export LC_ALL=C
project=$1
release=$2
manifest=$3
valid_id() {
  case "$1" in ''|[.-]*|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
}
valid_id "$project" && valid_id "$release" || exit 50
case "/$manifest/" in *//*|*/./*|*/../*|*[!a-zA-Z0-9_./-]*) exit 55 ;; esac
case "$HOME" in /*) ;; *) exit 50 ;; esac
root="$HOME/.opslink/projects/$project"
for dir in "$HOME/.opslink" "$HOME/.opslink/projects" "$root"; do
  test ! -L "$dir" || exit 50
  if ! test -d "$dir"; then mkdir "$dir" || exit 50; fi
done
cd "$root"
exec 9>>.release-lock
flock -n 9 || exit 51
tar --version | grep -q 'GNU tar' || exit 52
# Never extract over an old working tree, .env file or bind mount.
mkdir "$release" || exit 50
archive=$(mktemp "$root/.download.XXXXXXXX") || exit 50
trap 'rm -f "$archive"' EXIT
cat > "$archive"
test "$(wc -c < "$archive")" -eq "$4" || exit 53
test "$(gzip -dc "$archive" | head -c 268435457 | wc -c)" -le 268435456 || exit 54
tar --quoting-style=escape -tvzf "$archive" > "$release.list" || exit 53
trap 'rm -f "$archive" "$release.list"' EXIT
# GitHub archives have a single root component. Allow only ordinary files
# and directories, reject escaped names, links and traversal before extraction.
awk 'NR>20000 || $1 !~ /^[-d]/ {exit 1}' "$release.list" || exit 54
tar --quoting-style=escape -tzf "$archive" > "$release.list" || exit 53
awk '
  NR==1 {split($0,p,"/"); root=p[1]}
  index($0,root "/")!=1 || /^[/]/ || /(^|\/)\.\.?($|\/)/ || /\\/ || /[[:cntrl:]]/ || /(^|\/)\.git(modules)?($|\/)/ {exit 1}
  END {if (NR==0) exit 1}
' "$release.list" || exit 54
tar -xzf "$archive" --no-same-owner --no-same-permissions --strip-components=1 -C "$release" || exit 53
if test "$manifest" = "-"; then exit 0; fi
file="$root/$release/$manifest"
test -f "$file" && test ! -L "$file" || exit 55
work=$(mktemp -d "$root/.check.XXXXXXXX") || exit 50
trap 'rm -f "$archive" "$release.list" "$work"/*; rmdir "$work"' EXIT
compose() (
  cd "$root/$1" || exit 50
  config="$PWD/$manifest"
  shift
  docker compose -p "$project" -f "$config" "$@" 2>/dev/null
)

# Record only service hashes and pinned image names, never rendered YAML or
# secrets. A build-only service resolves to an unpinned name and fails closed.
snapshot() {
  test ! -L "$1" && test -f "$1/$manifest" && test ! -L "$1/$manifest" || return 1
  compose "$1" config --images > "$work/images" || return 1
  awk -F@sha256: '
    NF!=2 || $1 !~ /^[a-z0-9][a-z0-9._:\/-]*$/ || $2 !~ /^[0-9a-f]+$/ || length($2)!=64 {exit 1}
    END {if (NR==0) exit 1}
  ' "$work/images" || return 1
  compose "$1" config --hash '*' > "$work/config" || return 1
  awk 'NF!=2 || $1 !~ /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/ || $2 !~ /^[0-9a-f]+$/ || length($2)!=64 {exit 1}' "$work/config" || return 1
  test "$(wc -l < "$work/config")" -eq "$(wc -l < "$work/images")" || return 1
  sort "$work/config" > "$work/hashes" || return 1
  sort -u "$work/images" > "$work/pins" || return 1
  sha256sum "$1/$manifest" >> "$work/hashes" || return 1
  cat "$work/pins" >> "$work/hashes"
}

# Check each digest with the registry explicitly. Compose pull may silently
# fall back to a local build when a service also declares a build context.
available() {
  while IFS= read -r image; do
    if test "$1" = remote; then
      docker pull "$image" >/dev/null 2>&1 || return 1
    fi
    docker image inspect "$image" >/dev/null 2>&1 || return 1
  done < "$work/pins"
}
start() {
  compose "$1" up -d --no-build --pull never --wait --wait-timeout 120 >/dev/null
}

# A legacy managed stack may be upgraded, but cannot be an automatic rollback
# target until one successful, digest-pinned deployment has been recorded.
docker ps -a --filter "label=com.docker.compose.project=$project" \
  --format '{{.Label "com.docker.compose.project.config_files"}}' > "$release.list" || exit 56
previous=
while IFS= read -r existing; do
  dir=${existing#"$root/"}
  dir=${dir%"/$manifest"}
  valid_id "$dir" && test "$existing" = "$root/$dir/$manifest" || exit 57
  test -z "$previous" || test "$previous" = "$dir" || exit 57
  previous=$dir
done < "$release.list"

compose "$release" config --quiet >/dev/null || exit 58
snapshot "$release" || exit 60
available remote || exit 61
mv "$work/hashes" "$work/new"
awk 'NF==2 {print $1}' "$work/config" | sort > "$work/services"

rollback=
if test -e .current; then
  test ! -L .current && test -f .current || exit 64
  IFS= read -r recorded < .current || exit 64
  valid_id "$recorded" || exit 64
  if test -n "$previous"; then
    test "$previous" = "$recorded" || exit 64
    snapshot "$previous" && cmp -s "$work/hashes" "$previous.hashes" || exit 64
    available local || exit 64
    awk 'NF==2 {print $1}' "$work/config" | sort > "$work/old-services"
    # Never delete orphans, or claim a safe rollback after changing topology.
    if cmp -s "$work/services" "$work/old-services"; then rollback=$previous; fi
  fi
  cp .current "$work/prior" && mv -fT "$work/prior" .previous || exit 50
fi

# Re-resolve just before mutation to detect drift during a slow registry pull.
snapshot "$release" && cmp -s "$work/new" "$work/hashes" && available local || exit 64
mv -T "$work/new" "$release.hashes" || exit 50
printf '%s\n' "$release" > "$work/next" || exit 50
if start "$release"; then
  mv -fT "$work/next" .current || exit 63
  exit 0
fi

# A failed up can already have replaced some containers. Restoring config
# does not undo data migrations. Never rebuild, re-pull, or retry the new tree.
test -n "$rollback" || exit 59
snapshot "$rollback" && cmp -s "$work/hashes" "$rollback.hashes" && available local || exit 59
start "$rollback" || exit 59
exit 62
