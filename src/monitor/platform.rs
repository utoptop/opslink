//! Fixed commands, selected by capabilities on the target. Never interpolate user input.
pub fn diagnostic(name: &str) -> Option<&'static str> {
    Some(match name {
        "overview" => {
            r#"export LC_ALL=C
uptime
case $(uname -s) in
 Darwin) sysctl hw.memsize vm.swapusage; vm_stat; df -kP | awk '$1!="devfs" && $1!="map"' ;;
 Linux) if command -v free >/dev/null; then free -m; else head -n 8 /proc/meminfo; fi; df -kP | awk '$1!~/^(tmpfs|devtmpfs|overlay)$/ || $6=="/"' ;;
 *) df -kP ;;
esac"#
        }
        "cpu" => {
            r#"export LC_ALL=C
uptime
case $(uname -s) in
 Darwin) ps -A -r -o pid,comm,%cpu,%mem | head -21 ;;
 Linux) (ps -eo pid,comm,pcpu,pmem --sort=-pcpu 2>/dev/null || ps -o pid,comm,time) | head -21 ;;
 *) echo "CPU process metrics unavailable" >&2; exit 69 ;;
esac"#
        }
        "memory" => {
            r#"export LC_ALL=C
case $(uname -s) in
 Darwin) sysctl hw.memsize vm.swapusage; vm_stat; ps -A -m -o pid,comm,rss,%mem | head -21 ;;
 Linux) if command -v free >/dev/null; then free -m; else head -n 8 /proc/meminfo; fi; (ps -eo pid,comm,rss,pmem --sort=-rss 2>/dev/null || ps -o pid,comm,rss) | head -21 ;;
 *) echo "Memory metrics unavailable" >&2; exit 69 ;;
esac"#
        }
        "storage" => {
            r#"export LC_ALL=C
case $(uname -s) in
 Darwin) df -ki | awk '$1!="devfs" && $1!="map"' ;;
 *) df -kP; df -iP ;;
esac"#
        }
        "services" => {
            r#"export LC_ALL=C
if [ "$(uname -s)" = Darwin ]; then
  launchctl list | awk 'NR==1 || $2!=0' | head -100
elif command -v systemctl >/dev/null; then
  systemctl --failed --no-pager --no-legend
else
  echo "Service manager unavailable" >&2; exit 69
fi"#
        }
        "docker" => {
            r#"export LC_ALL=C
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
case $(uname -s) in Darwin|Linux) ;; *) echo "Docker probe unsupported" >&2; exit 65 ;; esac
sock=""
case "${DOCKER_HOST:-}" in
  unix://*) sock="${DOCKER_HOST#unix://}" ;;
  /*) sock="$DOCKER_HOST" ;;
  "")
    if [ -e /var/run/docker.sock ]; then sock=/var/run/docker.sock
    elif [ -e /run/docker.sock ]; then sock=/run/docker.sock
    fi
    ;;
esac
if ! command -v docker >/dev/null; then
  if [ -n "$sock" ] && [ -e "$sock" ]; then
    if [ ! -r "$sock" ] || [ ! -w "$sock" ]; then echo "Docker socket permission denied" >&2; exit 67; fi
    echo "Docker daemon unreachable (CLI missing)" >&2; exit 75
  fi
  echo "Docker socket missing" >&2; exit 66
fi
if output=$(docker stats --all --no-stream --format '{{json .}}' 2>&1); then
  printf '%s' "$output"
else
  case "$output" in
    *"unknown flag"*|*"template parsing error"*|*"not supported"*) echo "Docker CLI unsupported" >&2; exit 65 ;;
    *"permission denied"*|*"Permission denied"*|*"access denied"*) echo "Docker socket permission denied" >&2; exit 67 ;;
    *"no such file or directory"*) echo "Docker socket missing" >&2; exit 66 ;;
    *)
      if [ -n "$sock" ] && [ -e "$sock" ] && { [ ! -r "$sock" ] || [ ! -w "$sock" ]; }; then
        echo "Docker socket permission denied" >&2; exit 67
      fi
      echo "Docker daemon unreachable" >&2; exit 75
      ;;
  esac
fi"#
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_diagnoses() {
        for check in ["overview", "cpu", "memory", "storage"] {
            let result = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(diagnostic(check).unwrap())
                .output()
                .unwrap();
            assert!(result.status.success(), "{check}");
            assert!(!result.stdout.is_empty(), "{check}");
            assert!(!String::from_utf8_lossy(&result.stdout).contains("devfs "));
        }
        assert!(diagnostic("overview; true").is_none());
    }
}
