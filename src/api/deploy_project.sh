# Invoked by a dedicated SSH exec channel with positional arguments assembled
# only from a validated deployment record. The archive is sent on stdin.
set -eu
umask 077
unset TAR_OPTIONS GZIP
export LC_ALL=C
project=$1
release=$2
manifest=$3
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
# Reject existing stacks belonging to a different working tree.
docker ps -a --filter "label=com.docker.compose.project=$project" \
  --format '{{.Label "com.docker.compose.project.config_files"}}' > "$release.list" || exit 56
while IFS= read -r existing; do
  case "$existing" in "$root/"*"/$manifest") ;; *) exit 57 ;; esac
done < "$release.list"
cd "$root/$release"
docker compose -p "$project" -f "$file" config --quiet >/dev/null 2>&1 || exit 58
docker compose -p "$project" -f "$file" up -d --build --wait --wait-timeout 120 >/dev/null 2>&1 || exit 59
exit 0
