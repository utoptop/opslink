//! Optional, bounded Docker Engine reads. Never forward raw Docker responses.
use serde_json::Value;
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

const SOCKET: &str = "/run/docker.sock";
const HEADER: &str = "===AEGIS_DOCKER===\n";
type Counters = (u64, u64);
static PREVIOUS: LazyLock<Mutex<HashMap<String, Counters>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn connect(socket: &str) -> io::Result<UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: sockaddr_un contains only integer fields. Keep the final NUL.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if socket.len() >= addr.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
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
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // A full listen queue must not hang a sampling cycle.
    stream.set_nonblocking(true)?;
    // SAFETY: addr is initialized, live and covers exactly size bytes.
    if unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn decode(raw: &[u8]) -> Option<Value> {
    let split = raw.windows(4).position(|s| s == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    if split > 16384 || head.split_whitespace().nth(1)? != "200" {
        return None;
    }
    let mut bytes = &raw[split + 4..];
    let mut body = Vec::new();
    if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        loop {
            let n = bytes.windows(2).position(|s| s == b"\r\n")?;
            let size = usize::from_str_radix(
                std::str::from_utf8(&bytes[..n]).ok()?.split(';').next()?,
                16,
            )
            .ok()?;
            bytes = &bytes[n + 2..];
            if size == 0 {
                break;
            }
            body.extend_from_slice(bytes.get(..size)?);
            bytes = bytes[size..].strip_prefix(b"\r\n")?;
        }
        bytes = &body;
    } else if let Some(n) = head.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::to_owned)
    }) {
        if n.trim().parse::<usize>().ok()? != bytes.len() {
            return None;
        }
    }
    serde_json::from_slice(bytes).ok()
}

fn get(socket: &str, path: &str, end: Instant, cap: usize) -> Option<Value> {
    use std::os::fd::AsRawFd;
    let mut s = connect(socket).ok()?;
    s.set_write_timeout(Some(end.checked_duration_since(Instant::now())?))
        .ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut buf = [0; 8192];
    let mut raw = Vec::new();
    let mut fd = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let millis = end.checked_duration_since(Instant::now())?.as_millis() as i32;
        // SAFETY: fd refers to the live stream, array length is exactly one.
        if unsafe { libc::poll(&mut fd, 1, millis) } <= 0 {
            return None;
        }
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return decode(&raw);
        }
        if raw.len() + n > cap {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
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

fn report(socket: &str, end: Instant) -> Option<String> {
    let list = get(socket, "/containers/json?all=1", end, 2 << 20)?;
    let list = list.as_array()?;
    if list.len() > 1024 {
        return None;
    }
    let mut out = format!("{HEADER}DOCKER_OK\n");
    let mut ids = Vec::new();
    for c in list {
        let id = c["Id"].as_str()?;
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let name = clean(c["Names"][0].as_str()?.trim_start_matches('/'));
        let state = clean(c["State"].as_str()?);
        let image = clean(c["Image"].as_str()?);
        let status = clean(c["Status"].as_str()?);
        let date = created(&c["Created"])?;
        out.push_str(&format!(
            "{id}\t{name}\t{image}\t{state}\t{status}\t{}\t{date}\n",
            ports(&c["Ports"])
        ));
        if out.len() > 512 << 10 {
            return None;
        }
        if state == "running" {
            ids.push(id);
        }
    }
    if !ids.is_empty() {
        out.push_str("===AEGIS_DOCKER_STATS===\n");
    }
    let mut prev = PREVIOUS.lock().ok()?;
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
                    if let Some(v) = get(socket, &path, deadline, 128 << 10) {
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
    Some(out)
}

pub fn sample() -> String {
    if std::fs::metadata(SOCKET).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return format!("{HEADER}DOCKER_NONE\n");
    }
    report(SOCKET, Instant::now() + Duration::from_secs(3))
        .unwrap_or_else(|| format!("{HEADER}DOCKER_ERR\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bounded_http() {
        assert_eq!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n1\r\n]\r\n0\r\n\r\n"),Some(json!([])));
        assert!(decode(b"HTTP/1.1 403 Denied\r\n\r\n[]").is_none());
        assert!(decode(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n[]").is_none());
        assert!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFF\r\n[]").is_none());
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
        let result = report(&path, end);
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
}
