//! Diagnostic-only counters; keep their overhead outside the HTTP timer.
use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct HttpTiming {
    pub connect: f64,
    pub sent: f64,
    pub first_byte: f64,
    pub body_complete: f64,
    pub eof: f64,
}

fn millis(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn content_end(raw: &[u8]) -> io::Result<Option<usize>> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let header = std::str::from_utf8(&raw[..split]).map_err(|_| invalid("invalid HTTP header"))?;
    let lengths: Vec<_> = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .collect();
    if lengths.len() != 1 {
        return Err(invalid("expected one Content-Length"));
    }
    let length: usize = lengths[0]
        .1
        .trim()
        .parse()
        .map_err(|_| invalid("invalid Content-Length"))?;
    let end = (split + 4)
        .checked_add(length)
        .ok_or_else(|| invalid("length overflow"))?;
    if end as u64 > RESPONSE_CAP {
        return Err(invalid("HTTP response exceeds byte cap"));
    }
    Ok(Some(end))
}

pub fn request(method: &str, path: &str, body: &[u8]) -> io::Result<(Vec<u8>, HttpTiming)> {
    let start = Instant::now();
    let mut timing = HttpTiming::default();
    let address: SocketAddr = "127.0.0.1:9200".parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
    timing.connect = millis(start);
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(&request_bytes(method, path, body))?;
    timing.sent = millis(start);
    let mut raw = Vec::new();
    let mut end = None;
    let mut buffer = [0u8; 8192];
    loop {
        let n = stream.read(&mut buffer)?;
        let now = millis(start);
        if n == 0 {
            timing.eof = now;
            break;
        }
        if raw.is_empty() {
            timing.first_byte = now;
        }
        raw.extend_from_slice(&buffer[..n]);
        if raw.len() as u64 > RESPONSE_CAP {
            return Err(invalid("HTTP response exceeds byte cap"));
        }
        if end.is_none() {
            end = content_end(&raw)?;
        }
        if end.is_some_and(|e| raw.len() >= e) && timing.body_complete == 0.0 {
            timing.body_complete = now;
        }
    }
    Ok((response_body(&raw)?.to_vec(), timing))
}

pub struct Snapshot {
    threads: BTreeMap<u32, [u64; 3]>,
    counters: [u64; 5],
}

fn process_stat(text: &str) -> io::Result<[u64; 4]> {
    let (_, rest) = text
        .rsplit_once(") ")
        .ok_or_else(|| invalid("invalid process stat"))?;
    let fields: Vec<_> = rest.split_whitespace().collect();
    let mut result = [0; 4];
    // /proc/PID/stat fields 10, 12, 14, 15; rest starts at field 3.
    for (i, field) in [7, 9, 11, 12].iter().enumerate() {
        result[i] = fields
            .get(*field)
            .ok_or_else(|| invalid("short process stat"))?
            .parse()
            .map_err(|_| invalid("invalid stat counter"))?;
    }
    Ok(result)
}

pub fn setup(output: &Path, counters: bool) -> io::Result<()> {
    let scheduler = if !counters {
        "not requested".to_owned()
    } else {
        match fs::write("/proc/sys/kernel/sched_schedstats", "1\n") {
            Ok(()) => fs::read_to_string("/proc/sys/kernel/sched_schedstats")?,
            Err(e) => format!("unavailable: {e}"),
        }
    };
    fs::write(
        output.join("profile-capabilities.txt"),
        format!("sched_schedstats={scheduler}\n"),
    )?;
    for (name, path) in [
        ("kernel-version", "/proc/version"),
        (
            "guest-clocksource",
            "/sys/devices/system/clocksource/clocksource0/current_clocksource",
        ),
    ] {
        fs::write(
            output.join(name),
            fs::read_to_string(path).unwrap_or_else(|e| format!("unavailable: {e}")),
        )?;
    }
    Ok(())
}

pub fn thread_names(pid: u32, output: &Path) -> io::Result<()> {
    let mut file = File::create(output)?;
    writeln!(file, "tid\tname")?;
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        let entry = entry?;
        match fs::read_to_string(entry.path().join("comm")) {
            Ok(name) => writeln!(
                file,
                "{}\t{}",
                entry.file_name().to_string_lossy(),
                name.trim()
            )?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn snapshot(pid: u32, label: &str, side: &str, raw: &mut File) -> io::Result<Snapshot> {
    let stat = process_stat(&fs::read_to_string(format!("/proc/{pid}/stat"))?)?;
    let io = fs::read_to_string(format!("/proc/{pid}/io"))?;
    let read_bytes = io
        .lines()
        .find_map(|line| line.strip_prefix("read_bytes: "))
        .ok_or_else(|| invalid("missing process read_bytes"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| invalid("invalid process read_bytes"))?;
    let mut threads = BTreeMap::new();
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        let entry = entry?;
        let tid: u32 = entry
            .file_name()
            .to_string_lossy()
            .parse()
            .map_err(|_| invalid("invalid tid"))?;
        let text = match fs::read_to_string(entry.path().join("schedstat")) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let values: Vec<u64> = text
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| invalid("invalid schedstat"))?;
        let values: [u64; 3] = values
            .try_into()
            .map_err(|_| invalid("unexpected schedstat shape"))?;
        writeln!(
            raw,
            "{label}\t{side}\t{tid}\t{}\t{}\t{}",
            values[0], values[1], values[2]
        )?;
        threads.insert(tid, values);
    }
    Ok(Snapshot {
        threads,
        counters: [stat[0], stat[1], stat[2], stat[3], read_bytes],
    })
}

pub fn delta(before: &Snapshot, after: &Snapshot) -> io::Result<([u64; 8], usize)> {
    let mut values = [0; 8];
    for (tid, new) in &after.threads {
        let old = before.threads.get(tid).copied().unwrap_or([0; 3]);
        for i in 0..3 {
            values[i] += new[i]
                .checked_sub(old[i])
                .ok_or_else(|| invalid("schedstat counter regressed"))?;
        }
    }
    for i in 0..5 {
        values[i + 3] = after.counters[i]
            .checked_sub(before.counters[i])
            .ok_or_else(|| invalid("process counter regressed"))?;
    }
    let vanished = before
        .threads
        .keys()
        .filter(|id| !after.threads.contains_key(id))
        .count();
    Ok((values, vanished))
}

pub fn measure(
    pid: u32,
    label: &str,
    body: &[u8],
    table: &mut File,
    raw: &mut File,
    counters: bool,
) -> io::Result<(Vec<u8>, f64)> {
    let before_started = Instant::now();
    let before = if counters {
        Some(snapshot(pid, label, "before", raw)?)
    } else {
        None
    };
    let before_ms = millis(before_started);
    let utc_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid("guest clock before epoch"))?
        .as_nanos();
    let started = Instant::now();
    let (response, timing) = request("POST", "/spike-*/_search", body)?;
    let elapsed = millis(started);
    let after_started = Instant::now();
    let after = if counters {
        Some(snapshot(pid, label, "after", raw)?)
    } else {
        None
    };
    let after_ms = millis(after_started);
    write!(table, "{label}\t{utc_ns}\t{elapsed:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{before_ms:.3}\t{after_ms:.3}",
        timing.connect, timing.sent, timing.first_byte, timing.body_complete, timing.eof)?;
    if let (Some(before), Some(after)) = (before, after) {
        let (values, vanished) = delta(&before, &after)?;
        write!(table, "\t{vanished}")?;
        for value in values {
            write!(table, "\t{value}")?;
        }
    } else {
        for _ in 0..9 {
            write!(table, "\tNA")?;
        }
    }
    writeln!(table)?;
    Ok((response, elapsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_parser_handles_spaces_and_parentheses_in_comm() {
        let rest = "R 1 2 3 4 5 6 17 8 19 10 211 312";
        assert_eq!(
            process_stat(&format!("7 (a ) tricky) {rest}")).unwrap(),
            [17, 19, 211, 312]
        );
        assert!(process_stat("7 (short) R 1").is_err());
    }
    #[test]
    fn framing_waits_for_header_and_rejects_ambiguous_lengths() {
        assert_eq!(
            content_end(b"HTTP/1.1 200 OK\r\nContent-Len").unwrap(),
            None
        );
        let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{";
        assert_eq!(content_end(bytes).unwrap(), Some(bytes.len() + 1));
        assert!(
            content_end(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n")
                .is_err()
        );
        assert!(content_end(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n").is_err());
    }
    #[test]
    fn deltas_include_new_threads_and_disclose_vanished_threads() {
        let a = Snapshot {
            threads: BTreeMap::from([(1, [10, 20, 3]), (2, [8, 7, 6])]),
            counters: [1; 5],
        };
        let b = Snapshot {
            threads: BTreeMap::from([(1, [15, 28, 4]), (3, [2, 3, 1])]),
            counters: [3; 5],
        };
        assert_eq!(delta(&a, &b).unwrap(), ([7, 11, 2, 2, 2, 2, 2, 2], 1));
        assert!(delta(&b, &a).is_err());
    }
}
