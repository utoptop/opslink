//! Linux host counters. Never invoke a shell or walk the host's file tree.
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Mutex,
    time::Instant,
};

fn read(path: impl AsRef<Path>, cap: u64) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?.take(cap).read_to_string(&mut text)?;
    Ok(text)
}

fn thermal(sys: &Path, out: &mut String) {
    let mut emit = |p| {
        if let Some(t) = read(p, 64).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
            let _ = writeln!(out, "{t}");
        }
    };
    for (dir, prefix) in [("class/thermal", "thermal_zone"), ("class/hwmon", "hwmon")] {
        let Ok(entries) = fs::read_dir(sys.join(dir)) else {
            continue;
        };
        for e in entries.flatten().take(64) {
            if !e.file_name().to_string_lossy().starts_with(prefix) {
                continue;
            }
            if prefix == "thermal_zone" {
                emit(e.path().join("temp"));
            } else if let Ok(sensors) = fs::read_dir(e.path()) {
                for sensor in sensors.flatten().take(128) {
                    let name = sensor.file_name();
                    let s = name.to_string_lossy();
                    if s.starts_with("temp") && s.ends_with("_input") {
                        emit(sensor.path());
                    }
                }
            }
        }
    }
}

// /proc/net/{tcp,udp}{,6} encodes each 32-bit word in machine byte order.
fn endpoint(addr: &str) -> Option<String> {
    let (hex, port) = addr.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if !hex.is_ascii() {
        return None;
    }
    match hex.len() {
        8 => Some(format!(
            "{}:{port}",
            Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes())
        )),
        32 => {
            let mut bytes = [0; 16];
            for (i, word) in bytes.chunks_exact_mut(4).enumerate() {
                word.copy_from_slice(
                    &u32::from_str_radix(&hex[8 * i..8 * i + 8], 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            Some(format!("[{}]:{port}", Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn ports(root: &Path, out: &mut String) {
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(f) = File::open(root.join("net").join(proto)) else {
            continue;
        };
        let tcp = proto.starts_with("tcp");
        let (code, state) = if tcp {
            ("0A", "LISTEN")
        } else {
            ("07", "UNCONN")
        };
        for line in BufReader::new(f.take(256 * 1024))
            .lines()
            .map_while(Result::ok)
            .skip(1)
            .take(4096)
        {
            let mut fields = line.split_ascii_whitespace();
            let Some(local) = fields.nth(1) else { continue };
            if fields.nth(1) == Some(code) {
                if let Some(addr) = endpoint(local) {
                    let _ = writeln!(out, "{proto} {state} 0 0 {addr} *:*");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn disks(root: &Path, mounts: &str, out: &mut String) {
    use std::{
        collections::HashSet,
        ffi::CString,
        os::fd::{AsRawFd, FromRawFd},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let Ok(base) = File::options().read(true).custom_flags(flags).open(root) else {
        return;
    };
    // Resolve only mount-point directories, never symlinks or business files.
    let directory = |mount: &str| -> Option<File> {
        let mut fd = base.try_clone().ok()?;
        for part in mount.split('/').filter(|part| !part.is_empty()) {
            if part == ".." || part == "." {
                return None;
            }
            let name = CString::new(part).ok()?;
            // SAFETY: fd and the NUL-terminated component are live for openat.
            let next = unsafe { libc::openat(fd.as_raw_fd(), name.as_ptr(), flags) };
            if next < 0 {
                return None;
            }
            // SAFETY: each successful openat returns a new owned descriptor.
            fd = unsafe { File::from_raw_fd(next) };
        }
        Some(fd)
    };
    let mut seen = HashSet::new();
    let mut measure = |mount: &str, source: &str, device: Option<&str>| {
        let Some(fd) = directory(mount) else { return };
        let Ok(meta) = fd.metadata() else { return };
        let dev = meta.dev();
        if seen.contains(&dev)
            || device.is_some_and(|id| id != format!("{}:{}", libc::major(dev), libc::minor(dev)))
        {
            return;
        }
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: fstatvfs fills the buffer only on success.
        if unsafe { libc::fstatvfs(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return;
        }
        let st = unsafe { st.assume_init() };
        let kb = |n| (u128::from(n) * u128::from(st.f_frsize)) / 1024;
        let total = kb(st.f_blocks);
        let used = kb(st.f_blocks.saturating_sub(st.f_bfree));
        let avail = kb(st.f_bavail);
        if total == 0 || used + avail == 0 || avail > total {
            return;
        }
        let pct = 100. * used as f64 / (used + avail) as f64;
        seen.insert(dev);
        let _ = writeln!(out, "{source} {total} {used} {avail} {pct:.2}% {mount}");
    };
    for line in mounts.lines().take(4096) {
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let mut fields = head.split_ascii_whitespace();
        let (Some(device), Some(path)) = (fields.nth(2), fields.nth(1)) else {
            continue;
        };
        let mut fs = tail.split_ascii_whitespace();
        let (Some(kind), Some(source)) = (fs.next(), fs.next()) else {
            continue;
        };
        if !matches!(
            kind,
            "ext2"
                | "ext3"
                | "ext4"
                | "xfs"
                | "btrfs"
                | "f2fs"
                | "zfs"
                | "vfat"
                | "exfat"
                | "bcachefs"
                | "overlay"
        ) || (!source.starts_with("/dev/") && kind != "zfs" && path != "/")
            || source.starts_with("/dev/loop")
            || !path.starts_with('/')
            || [
                "/var/lib/docker/",
                "/var/lib/kubelet/",
                "/var/lib/containers/",
                "/run/",
                "/sys/",
                "/proc/",
                "/dev/",
            ]
            .iter()
            .any(|prefix| path.starts_with(prefix))
        {
            continue;
        }
        measure(&path.replace("\\040", " "), source, Some(device));
    }
    // hidepid can prevent reading PID 1's mountinfo. The root bind still works.
    measure("/", "host-root", None);
}

fn agent() -> serde_json::Value {
    static LAST: Mutex<Option<(Instant, f64)>> = Mutex::new(None);
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage writes the complete struct on success.
    let cpu = if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
        let usage = unsafe { usage.assume_init() };
        let sec = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
        let seconds = sec(usage.ru_utime) + sec(usage.ru_stime);
        let now = Instant::now();
        LAST.lock()
            .ok()
            .and_then(|mut last| last.replace((now, seconds)))
            .and_then(|(at, old)| {
                let dt = now.saturating_duration_since(at).as_secs_f64();
                (dt > 0. && seconds >= old).then(|| ((seconds - old) * 10000. / dt).round() / 100.)
            })
    } else {
        None
    };
    let rss = read("/proc/self/status", 16384).ok().and_then(|raw| {
        raw.lines().find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        })
    });
    let uptime = read("/proc/self/stat", 4096).ok().and_then(|raw| {
        let start = raw
            .rsplit_once(") ")?
            .1
            .split_whitespace()
            .nth(19)?
            .parse::<u64>()
            .ok()?;
        let up = read("/proc/uptime", 128)
            .ok()?
            .split_whitespace()
            .next()?
            .parse::<f64>()
            .ok()?;
        // SAFETY: sysconf has no pointer arguments.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        (hz > 0).then(|| (up - start as f64 / hz as f64).max(0.) as u64)
    });
    serde_json::json!({"rss_bytes":rss,"cpu_percent":cpu,"uptime_secs":uptime})
}

pub fn sample() -> io::Result<String> {
    collect(
        Path::new("/host/proc"),
        Path::new("/host/sys"),
        Path::new("/host/root"),
    )
}

fn collect(procfs: &Path, sys: &Path, root: &Path) -> io::Result<String> {
    let mem = read(procfs.join("meminfo"), 16384)?;
    if !mem.lines().any(|l| {
        l.starts_with("MemTotal:")
            && l.split_whitespace()
                .nth(1)
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|n| n > 0)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing host memory counters",
        ));
    }
    let optional = |path: &str, max| read(procfs.join(path), max).unwrap_or_default();
    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "===AEGIS_OS===\nLinux {} {}\n===AEGIS_UPTIME===\n{}\n===AEGIS_CPU===",
        optional("sys/kernel/osrelease", 256).trim(),
        std::env::consts::ARCH,
        optional("uptime", 128).trim()
    );
    for line in optional("stat", 131072)
        .lines()
        .take_while(|s| s.starts_with("cpu"))
    {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(
        out,
        "===AEGIS_LOAD===\n{}\n===AEGIS_MEM===\n{}\n===AEGIS_THERMAL===",
        optional("loadavg", 256).trim(),
        mem.trim()
    );
    thermal(sys, &mut out);
    let _ = writeln!(
        out,
        "===AEGIS_BLOCK===\n{}\n===AEGIS_NET===\n{}\n===AEGIS_PORTS===",
        optional("diskstats", 65536).trim(),
        optional("net/dev", 65536).trim()
    );
    ports(procfs, &mut out);
    out.push_str("===AEGIS_DISK===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n");
    #[cfg(target_os = "linux")]
    disks(root, &optional("1/mountinfo", 524288), &mut out);
    #[cfg(not(target_os = "linux"))]
    let _ = root;
    let _ = writeln!(out, "===AEGIS_AGENT===\n{}", agent());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proc_socket_addresses() {
        if cfg!(target_endian = "little") {
            assert_eq!(endpoint("0100007F:01BB").as_deref(), Some("127.0.0.1:443"));
            assert_eq!(
                endpoint("00000000000000000000000001000000:0050").as_deref(),
                Some("[::1]:80")
            );
        }
        assert!(endpoint("bad:XYZ").is_none());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_host_snapshot() {
        let s = collect(Path::new("/proc"), Path::new("/sys"), Path::new("/")).unwrap();
        assert!(s.contains("===AEGIS_CPU===\ncpu "));
        assert!(s.contains("MemTotal:"));
        assert!(s.contains("===AEGIS_DISK===\nFilesystem"));
        let meta: serde_json::Value =
            serde_json::from_str(s.split_once("===AEGIS_AGENT===\n").unwrap().1).unwrap();
        assert!(meta["rss_bytes"].is_u64());
        assert!(meta["uptime_secs"].is_u64());
        assert!(!s.contains("===AEGIS_DOCKER===") && s.ends_with('\n'));
    }
}
