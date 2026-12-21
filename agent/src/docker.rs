//! Optional, bounded native Docker Engine reads over Unix socket (or DOCKER_HOST).
//! Pure Rust HTTP client; no Docker CLI or Python dependency. Never forward raw Docker responses.
use serde_json::Value;
use std::{
    collections::HashMap,
    env,
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    os::unix::net::UnixStream,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

const DEFAULT_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];
const HEADER: &str = "===AEGIS_DOCKER===\n";
type Counters = (u64, u64);
static PREVIOUS: LazyLock<Mutex<HashMap<String, Counters>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Unix(String),
    Tcp(String),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum DockerErr {
    SocketMissing,
    PermissionDenied,
    DaemonUnreachable,
}

impl DockerErr {
    fn marker(self) -> &'static str {
        match self {
            Self::SocketMissing => "DOCKER_SOCKET_MISSING",
            Self::PermissionDenied => "DOCKER_PERMISSION_DENIED",
            Self::DaemonUnreachable => "DOCKER_DAEMON_UNREACHABLE",
        }
    }
}

pub(crate) fn parse_docker_host(raw: &str) -> Result<Endpoint, DockerErr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DockerErr::DaemonUnreachable);
    }
    if let Some(path) = trimmed.strip_prefix("unix://") {
        if path.is_empty() {
            return Err(DockerErr::SocketMissing);
        }
        return Ok(Endpoint::Unix(path.to_owned()));
    }
    if trimmed.starts_with('/') {
        return Ok(Endpoint::Unix(trimmed.to_owned()));
    }
    if let Some(addr) = trimmed
        .strip_prefix("tcp://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        let addr = addr.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err(DockerErr::DaemonUnreachable);
        }
        return Ok(Endpoint::Tcp(addr.to_owned()));
    }
    Err(DockerErr::DaemonUnreachable)
}

fn resolve_endpoint() -> Result<Endpoint, DockerErr> {
    if let Ok(raw) = env::var("DOCKER_HOST")
        && !raw.trim().is_empty()
    {
        return parse_docker_host(&raw);
    }
    for candidate in DEFAULT_SOCKETS {
        match std::fs::metadata(candidate) {
            Ok(_) => return Ok(Endpoint::Unix((*candidate).to_owned())),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(DockerErr::PermissionDenied);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return Err(DockerErr::DaemonUnreachable),
        }
    }
    Err(DockerErr::SocketMissing)
}

fn classify_io(err: &io::Error) -> DockerErr {
    if matches!(err.kind(), io::ErrorKind::PermissionDenied)
        || matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    {
        return DockerErr::PermissionDenied;
    }
    if matches!(err.kind(), io::ErrorKind::NotFound)
        || matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
    {
        return DockerErr::SocketMissing;
    }
    DockerErr::DaemonUnreachable
}

fn connect_unix(socket: &str) -> Result<UnixStream, DockerErr> {
    use std::os::fd::{AsRawFd, FromRawFd};
    if let Err(e) = std::fs::metadata(socket) {
        return Err(classify_io(&e));
    }
    // SAFETY: sockaddr_un contains only integer fields. Keep the final NUL.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if socket.len() >= addr.sun_path.len() {
        return Err(DockerErr::DaemonUnreachable);
    }
    addr.sun_family = libc::AF_UNIX as _;
    for (to, b) in addr.sun_path.iter_mut().zip(socket.bytes()) {
        *to = b as _;
    }
    let size = std::mem::size_of_val(&addr) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = size as _;
    }
    // SAFETY: socket returns a fresh descriptor; transfer ownership exactly once.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(classify_io(&io::Error::last_os_error()));
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // A full listen queue must not hang a sampling cycle.
    stream.set_nonblocking(true).map_err(|e| classify_io(&e))?;
    // SAFETY: addr is initialized, live and covers exactly size bytes.
    if unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            size,
        )
    } != 0
    {
        return Err(classify_io(&io::Error::last_os_error()));
    }
    stream.set_nonblocking(false).map_err(|e| classify_io(&e))?;
    Ok(stream)
}

fn decode_http(raw: &[u8]) -> Result<Value, DockerErr> {
    let split = raw
        .windows(4)
        .position(|s| s == b"\r\n\r\n")
        .ok_or(DockerErr::DaemonUnreachable)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| DockerErr::DaemonUnreachable)?;
    if split > 16384 {
        return Err(DockerErr::DaemonUnreachable);
    }
    let status = head
        .split_whitespace()
        .nth(1)
        .ok_or(DockerErr::DaemonUnreachable)?;
    if matches!(status, "401" | "403") {
        return Err(DockerErr::PermissionDenied);
    }
    if status != "200" {
        return Err(DockerErr::DaemonUnreachable);
    }
    let mut bytes = &raw[split + 4..];
    let mut body = Vec::new();
    if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        loop {
            let n = bytes
                .windows(2)
                .position(|s| s == b"\r\n")
                .ok_or(DockerErr::DaemonUnreachable)?;
            let size = usize::from_str_radix(
                std::str::from_utf8(&bytes[..n])
                    .map_err(|_| DockerErr::DaemonUnreachable)?
                    .split(';')
                    .next()
                    .ok_or(DockerErr::DaemonUnreachable)?,
                16,
            )
            .map_err(|_| DockerErr::DaemonUnreachable)?;
            bytes = &bytes[n + 2..];
            if size == 0 {
                break;
            }
            body.extend_from_slice(bytes.get(..size).ok_or(DockerErr::DaemonUnreachable)?);
            bytes = bytes[size..]
                .strip_prefix(b"\r\n")
                .ok_or(DockerErr::DaemonUnreachable)?;
        }
        bytes = &body;
    } else if let Some(n) = head.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::to_owned)
    }) {
        if n.trim()
            .parse::<usize>()
            .map_err(|_| DockerErr::DaemonUnreachable)?
            != bytes.len()
        {
            return Err(DockerErr::DaemonUnreachable);
        }
    }
    serde_json::from_slice(bytes).map_err(|_| DockerErr::DaemonUnreachable)
}

#[cfg(test)]
fn decode(raw: &[u8]) -> Option<Value> {
    decode_http(raw).ok()
}

fn read_fd_bounded<S: Read + std::os::fd::AsRawFd>(
    stream: &mut S,
    end: Instant,
    cap: usize,
) -> Result<Value, DockerErr> {
    let mut buf = [0; 8192];
    let mut raw = Vec::new();
    let mut fd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let millis = end
            .checked_duration_since(Instant::now())
            .ok_or(DockerErr::DaemonUnreachable)?
            .as_millis() as i32;
        // SAFETY: fd refers to the live stream, array length is exactly one.
        if unsafe { libc::poll(&mut fd, 1, millis) } <= 0 {
            return Err(DockerErr::DaemonUnreachable);
        }
        let n = stream.read(&mut buf).map_err(|e| classify_io(&e))?;
        if n == 0 {
            return decode_http(&raw);
        }
        if raw.len() + n > cap {
            return Err(DockerErr::DaemonUnreachable);
        }
        raw.extend_from_slice(&buf[..n]);
    }
}

fn get(endpoint: &Endpoint, path: &str, end: Instant, cap: usize) -> Result<Value, DockerErr> {
    let budget = end
        .checked_duration_since(Instant::now())
        .ok_or(DockerErr::DaemonUnreachable)?;
    match endpoint {
        Endpoint::Unix(socket) => {
            let mut s = connect_unix(socket)?;
            s.set_write_timeout(Some(budget))
                .map_err(|e| classify_io(&e))?;
            write!(
                s,
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .map_err(|e| classify_io(&e))?;
            read_fd_bounded(&mut s, end, cap)
        }
        Endpoint::Tcp(addr) => {
            let sock = addr
                .to_socket_addrs()
                .map_err(|_| DockerErr::DaemonUnreachable)?
                .next()
                .ok_or(DockerErr::DaemonUnreachable)?;
            let mut s = TcpStream::connect_timeout(&sock, budget)
                .map_err(|_| DockerErr::DaemonUnreachable)?;
            s.set_write_timeout(Some(budget))
                .map_err(|_| DockerErr::DaemonUnreachable)?;
            write!(
                s,
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .map_err(|_| DockerErr::DaemonUnreachable)?;
            read_fd_bounded(&mut s, end, cap)
        }
    }
}

fn cpu(v: &Value) -> Option<Counters> {
    Some((
        v["cpu_usage"]["total_usage"].as_u64()?,
        v["system_cpu_usage"].as_u64()?,
    ))
}

fn stats(id: &str, v: &Value, previous: Option<Counters>) -> Option<String> {
    let cur = &v["cpu_stats"];
    let cores = cur["online_cpus"]
        .as_u64()
        .or_else(|| {
            cur["cpu_usage"]["percpu_usage"]
                .as_array()
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0);
    let usage = cpu(cur)
        .zip(previous.or_else(|| cpu(&v["precpu_stats"])))
        .and_then(|((a, b), (x, y))| Some((a.checked_sub(x)?, b.checked_sub(y)?)))
        .filter(|(_, delta)| *delta > 0 && cores > 0)
        .map(|(a, b)| format!("{:.2}%", 100.0 * a as f64 * cores as f64 / b as f64))
        .unwrap_or_default();
    let m = &v["memory_stats"];
    let used = m["usage"].as_u64()?;
    let cache = ["total_inactive_file", "inactive_file"]
        .iter()
        .find_map(|key| m["stats"][*key].as_u64())
        .filter(|n| *n < used)
        .unwrap_or(0);
    let used = used - cache;
    let limit = m["limit"].as_u64()?;
    let pct = if limit > 0 {
        format!("{:.2}%", 100.0 * used as f64 / limit as f64)
    } else {
        String::new()
    };
    let net = v["networks"]
        .as_object()
        .map(|nets| {
            let sum = |k: &str| {
                nets.values()
                    .filter_map(|n| n[k].as_u64())
                    .fold(0u64, u64::saturating_add)
            };
            format!("{}B / {}B", sum("rx_bytes"), sum("tx_bytes"))
        })
        .unwrap_or_default();
    let disk = v["blkio_stats"]["io_service_bytes_recursive"]
        .as_array()
        .map(|rows| {
            let sum = |op: &str| {
                rows.iter()
                    .filter(|x| x["op"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(op)))
                    .filter_map(|x| x["value"].as_u64())
                    .fold(0u64, u64::saturating_add)
            };
            format!("{}B / {}B", sum("read"), sum("write"))
        })
        .unwrap_or_default();
    let pids = v["pids_stats"]["current"]
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_default();
    Some(format!(
        "{id}\t{usage}\t{used}B / {limit}B\t{pct}\t{net}\t{disk}\t{pids}\n"
    ))
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(256).collect()
}

fn created(v: &Value) -> Option<String> {
    let unix: libc::time_t = v.as_i64()?.try_into().ok()?;
    let mut time = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: gmtime_r writes to a caller-owned tm, used only after success.
    let t = unsafe { libc::gmtime_r(&unix, time.as_mut_ptr()).as_ref()? };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} +0000 UTC",
        i64::from(t.tm_year) + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    ))
}

fn ports(v: &Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|p| {
            let port = p["PrivatePort"].as_u64()?;
            let kind = clean(p["Type"].as_str()?);
            let prefix = p["PublicPort"]
                .as_u64()
                .map(|n| format!("{}:{n}->", clean(p["IP"].as_str().unwrap_or_default())))
                .unwrap_or_default();
            Some(format!("{prefix}{port}/{kind}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn report(endpoint: &Endpoint, end: Instant) -> Result<String, DockerErr> {
    let list = get(endpoint, "/containers/json?all=1", end, 2 << 20)?;
    let list = list.as_array().ok_or(DockerErr::DaemonUnreachable)?;
    if list.len() > 1024 {
        return Err(DockerErr::DaemonUnreachable);
    }
    let mut out = format!("{HEADER}DOCKER_OK\n");
    let mut ids = Vec::new();
    for c in list {
        let id = c["Id"].as_str().ok_or(DockerErr::DaemonUnreachable)?;
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DockerErr::DaemonUnreachable);
        }
        let name = clean(
            c["Names"][0]
                .as_str()
                .ok_or(DockerErr::DaemonUnreachable)?
                .trim_start_matches('/'),
        );
        let state = clean(c["State"].as_str().ok_or(DockerErr::DaemonUnreachable)?);
        let image = clean(c["Image"].as_str().ok_or(DockerErr::DaemonUnreachable)?);
        let status = clean(c["Status"].as_str().ok_or(DockerErr::DaemonUnreachable)?);
        let date = created(&c["Created"]).ok_or(DockerErr::DaemonUnreachable)?;
        out.push_str(&format!(
            "{id}\t{name}\t{image}\t{state}\t{status}\t{}\t{date}\n",
            ports(&c["Ports"])
        ));
        if out.len() > 512 << 10 {
            return Err(DockerErr::DaemonUnreachable);
        }
        if state == "running" {
            ids.push(id);
        }
    }
    if !ids.is_empty() {
        out.push_str("===AEGIS_DOCKER_STATS===\n");
    }
    let mut prev = PREVIOUS.lock().map_err(|_| DockerErr::DaemonUnreachable)?;
    let mut next = HashMap::new();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        let old = &*prev;
        for lane in 0..ids.len().min(4) {
            let part = ids.iter().skip(lane).step_by(4);
            workers.push(scope.spawn(move || {
                let mut rows = Vec::new();
                for &id in part {
                    if Instant::now() >= end {
                        break;
                    }
                    let path = format!("/containers/{id}/stats?stream=false&one-shot=true");
                    let deadline = end.min(Instant::now() + Duration::from_millis(750));
                    if let Ok(v) = get(endpoint, &path, deadline, 128 << 10) {
                        rows.push((
                            id,
                            cpu(&v["cpu_stats"]),
                            stats(id, &v, old.get(id).copied()),
                        ));
                    }
                }
                rows
            }));
        }
        for worker in workers {
            for (id, counters, row) in worker.join().unwrap_or_default() {
                if let Some(pair) = counters {
                    next.insert(id.to_owned(), pair);
                }
                if let Some(line) = row {
                    out.push_str(&line);
                }
            }
        }
    });
    *prev = next;
    Ok(out)
}

pub fn sample() -> String {
    match resolve_endpoint().and_then(|ep| report(&ep, Instant::now() + Duration::from_secs(3))) {
        Ok(out) => out,
        Err(err) => format!("{HEADER}{}\n", err.marker()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bounded_http_and_error_classification() {
        assert_eq!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n1\r\n]\r\n0\r\n\r\n"),Some(json!([])));
        assert_eq!(decode_http(b"HTTP/1.1 403 Denied\r\n\r\n[]"), Err(DockerErr::PermissionDenied));
        assert_eq!(decode_http(b"HTTP/1.1 500 Err\r\n\r\n[]"), Err(DockerErr::DaemonUnreachable));
        assert!(decode(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n[]").is_none());
        assert!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFF\r\n[]").is_none());

        assert_eq!(
            parse_docker_host("unix:///var/run/docker.sock"),
            Ok(Endpoint::Unix("/var/run/docker.sock".into()))
        );
        assert_eq!(
            parse_docker_host("/run/docker.sock"),
            Ok(Endpoint::Unix("/run/docker.sock".into()))
        );
        assert_eq!(
            parse_docker_host("tcp://127.0.0.1:2375"),
            Ok(Endpoint::Tcp("127.0.0.1:2375".into()))
        );
        assert_eq!(
            parse_docker_host("ssh://remote"),
            Err(DockerErr::DaemonUnreachable)
        );
        assert_eq!(
            report(
                &Endpoint::Unix("/tmp/opslink-nonexistent-docker.sock".into()),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(DockerErr::SocketMissing)
        );
    }

    #[test]
    fn local_read_only_socket() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        let path = format!("/tmp/opslink-mock-{}.sock", std::process::id());
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        let server = std::thread::spawn(move || {
            let id = "d".repeat(64);
            let mut requests = Vec::new();
            while requests.len() < 2 && Instant::now() < end {
                let Ok((mut conn, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let mut headers = BufReader::new(&conn).lines().map(Result::unwrap);
                requests.push(headers.next().unwrap());
                assert!(headers.any(|l| l.is_empty()));
                let response = if requests.len() == 1 {
                    json!([{"Id":id,"Names":["/demo"],"Image":"dev","State":"running","Status":"Up","Created":0}])
                } else {
                    json!({"memory_stats":{"usage":35,"limit":70},"pids_stats":{"current":2}})
                };
                conn.write_all(
                    format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{response}").as_bytes(),
                )
                .unwrap();
                conn.shutdown(std::net::Shutdown::Write).unwrap();
            }
            requests
        });
        let result = report(&Endpoint::Unix(path.clone()), end);
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            server.join().unwrap(),
            [
                "GET /containers/json?all=1 HTTP/1.1".to_owned(),
                format!(
                    "GET /containers/{}/stats?stream=false&one-shot=true HTTP/1.1",
                    "d".repeat(64)
                )
            ]
        );
        let result = result.unwrap();
        assert!(result.starts_with("===AEGIS_DOCKER===\nDOCKER_OK\n"));
        assert!(result.contains(
            "\tdemo\tdev\trunning\tUp\t\t1970-01-01 00:00:00 +0000 UTC\n===AEGIS_DOCKER_STATS===\n"
        ));
        assert!(
            result.ends_with("\t\t35B / 70B\t50.00%\t\t\t2\n"),
            "{result:?}"
        );
    }

    #[test]
    fn one_shot_counters() {
        let v = json!({"cpu_stats":{"cpu_usage":{"total_usage":120},"system_cpu_usage":200,"online_cpus":2},
           "memory_stats":{"usage":500,"limit":1000,"stats":{"inactive_file":100}},
           "networks":{"eth0":{"rx_bytes":3,"tx_bytes":4}},
           "blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":7}]},"pids_stats":{"current":1}});
        assert_eq!(
            stats("id", &v, Some((100, 100))).unwrap(),
            "id\t40.00%\t400B / 1000B\t40.00%\t3B / 4B\t7B / 0B\t1\n"
        );
        assert!(stats("id", &v, None).unwrap().starts_with("id\t\t"));
        assert_eq!(created(&json!(0)).unwrap(), "1970-01-01 00:00:00 +0000 UTC");
        assert_eq!(clean("name\t\nraw"), "nameraw");
    }

    #[test]
    fn classify_io_and_permission_denied_socket() {
        assert_eq!(
            classify_io(&io::Error::from_raw_os_error(libc::EACCES)),
            DockerErr::PermissionDenied
        );
        assert_eq!(
            classify_io(&io::Error::from_raw_os_error(libc::EPERM)),
            DockerErr::PermissionDenied
        );
        assert_eq!(
            classify_io(&io::Error::from_raw_os_error(libc::ENOENT)),
            DockerErr::SocketMissing
        );
        assert_eq!(
            classify_io(&io::Error::from_raw_os_error(libc::ECONNREFUSED)),
            DockerErr::DaemonUnreachable
        );
        assert_eq!(DockerErr::PermissionDenied.marker(), "DOCKER_PERMISSION_DENIED");
        assert_eq!(DockerErr::SocketMissing.marker(), "DOCKER_SOCKET_MISSING");
        assert_eq!(DockerErr::DaemonUnreachable.marker(), "DOCKER_DAEMON_UNREACHABLE");

        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixListener;
            let path = format!("/tmp/opslink-denied-{}.sock", std::process::id());
            let _ = std::fs::remove_file(&path);
            let _listener = UnixListener::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = report(
                &Endpoint::Unix(path.clone()),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap_err();
            let _ = std::fs::remove_file(&path);
            assert_eq!(err, DockerErr::PermissionDenied);
        }
    }
}
