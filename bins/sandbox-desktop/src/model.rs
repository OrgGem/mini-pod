//! UI-free state and formatting for the desktop console; everything here is unit tested.

use std::collections::VecDeque;

use sandbox_client::console::sanitize_terminal_text;
use sandbox_client::{ClientOutputKind, SandboxSummaryInfo};
use sandbox_core::{ExecExitStatus, SandboxId};

// shortcut: keep the last 1000 output lines in memory, add transcript export if full history is needed
pub const MAX_OUTPUT_LINES: usize = 1000;
/// A line with no newline yet is flushed once its pending bytes reach this size.
pub const MAX_PENDING_LINE_BYTES: usize = 8 * 1024;

/// Remaining lease time as `1h 02m`, `4m 05s` or `12s`.
pub fn format_ttl(remaining_ms: u64) -> String {
    let secs = remaining_ms / 1000;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Live host RSS against the configured budget, in MiB: `256 / 512 MiB`.
pub fn format_rss(live_bytes: Option<u64>, budget_mb: Option<u32>) -> String {
    let live = live_bytes.map_or_else(|| "-".to_owned(), |b| (b / (1024 * 1024)).to_string());
    match budget_mb {
        Some(budget) => format!("{live} / {budget} MiB"),
        None => format!("{live} MiB / unlimited"),
    }
}

/// Keeps the previous selection when it is still listed, otherwise selects the first sandbox.
pub fn reselect(previous: Option<&SandboxId>, rows: &[SandboxSummaryInfo]) -> Option<SandboxId> {
    previous
        .filter(|id| rows.iter().any(|row| &row.id == *id))
        .cloned()
        .or_else(|| rows.first().map(|row| row.id.clone()))
}

/// Same convention as `sandbox-cli tui`: the typed line runs through the guest's `/bin/sh -c`.
pub fn shell_argv(command_line: &str) -> Option<Vec<String>> {
    let trimmed = command_line.trim();
    (!trimmed.is_empty()).then(|| vec!["/bin/sh".to_owned(), "-c".to_owned(), trimmed.to_owned()])
}

/// One-line summary of how an exec ended.
pub fn format_exit(exit: &ExecExitStatus) -> String {
    let mut text = if exit.timed_out {
        "timed out (deadline reached)".to_owned()
    } else {
        match exit.code {
            Some(code) => format!("exit {code}"),
            None => "killed by signal".to_owned(),
        }
    };
    if exit.stdout_truncated {
        text.push_str(", stdout truncated");
    }
    if exit.stderr_truncated {
        text.push_str(", stderr truncated");
    }
    text
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Stdout,
    Stderr,
    Error,
}

/// Bounded output pane: splits exec chunks into sanitized lines per stream, decoding UTF-8 only
/// on whole lines so a character split across two chunks is not mangled.
#[derive(Debug, Default)]
pub struct OutputLog {
    lines: VecDeque<(Tone, String)>,
    pending_stdout: Vec<u8>,
    pending_stderr: Vec<u8>,
}

impl OutputLog {
    pub fn lines(&self) -> impl Iterator<Item = &(Tone, String)> {
        self.lines.iter()
    }

    pub fn push(&mut self, tone: Tone, text: &str) {
        for line in text.split('\n') {
            self.push_line(tone, sanitize_terminal_text(line));
        }
    }

    pub fn push_chunk(&mut self, kind: ClientOutputKind, data: &[u8]) {
        let (tone, pending) = self.pending_for(kind);
        pending.extend_from_slice(data);
        let mut complete = Vec::new();
        while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
            complete.push(pending.drain(..=pos).collect::<Vec<u8>>());
        }
        if pending.len() >= MAX_PENDING_LINE_BYTES {
            complete.push(std::mem::take(pending));
        }
        for raw in complete {
            self.push_raw_line(tone, &raw);
        }
    }

    /// Flushes unterminated lines of both streams, e.g. when the exec exits.
    pub fn flush(&mut self) {
        for kind in [ClientOutputKind::Stdout, ClientOutputKind::Stderr] {
            let (tone, pending) = self.pending_for(kind);
            if !pending.is_empty() {
                let raw = std::mem::take(pending);
                self.push_raw_line(tone, &raw);
            }
        }
    }

    fn pending_for(&mut self, kind: ClientOutputKind) -> (Tone, &mut Vec<u8>) {
        match kind {
            ClientOutputKind::Stdout => (Tone::Stdout, &mut self.pending_stdout),
            ClientOutputKind::Stderr => (Tone::Stderr, &mut self.pending_stderr),
        }
    }

    fn push_raw_line(&mut self, tone: Tone, raw: &[u8]) {
        let text = String::from_utf8_lossy(raw);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        let text = text.strip_suffix('\r').unwrap_or(text);
        self.push_line(tone, sanitize_terminal_text(text));
    }

    fn push_line(&mut self, tone: Tone, line: String) {
        if self.lines.len() == MAX_OUTPUT_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back((tone, line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox_core::NetworkPolicy;

    fn row(id: &str) -> SandboxSummaryInfo {
        SandboxSummaryInfo {
            id: SandboxId::new(id),
            pid: 1,
            alive: true,
            network: NetworkPolicy::Isolated,
            remaining_ttl_ms: 0,
            live_rss_bytes: None,
            reserved_rss_mb: 0,
            host_rss_budget_mb: None,
            host_storage_budget_mb: 0,
            docker_endpoint: None,
            allow_reaper_socket: false,
        }
    }

    fn texts(log: &OutputLog) -> Vec<(Tone, &str)> {
        log.lines()
            .map(|(tone, text)| (*tone, text.as_str()))
            .collect()
    }

    #[test]
    fn formats_ttl_and_rss() {
        assert_eq!(format_ttl(12_999), "12s");
        assert_eq!(format_ttl(245_000), "4m 05s");
        assert_eq!(format_ttl(3_720_000), "1h 02m");
        assert_eq!(
            format_rss(Some(256 * 1024 * 1024), Some(512)),
            "256 / 512 MiB"
        );
        assert_eq!(format_rss(None, Some(512)), "- / 512 MiB");
        assert_eq!(format_rss(Some(0), None), "0 MiB / unlimited");
    }

    #[test]
    fn reselect_keeps_listed_selection_and_falls_back_to_first() {
        let rows = [row("a"), row("b")];
        let b = SandboxId::new("b");
        assert_eq!(reselect(Some(&b), &rows), Some(b));
        assert_eq!(
            reselect(Some(&SandboxId::new("gone")), &rows),
            Some(SandboxId::new("a"))
        );
        assert_eq!(reselect(None, &rows), Some(SandboxId::new("a")));
        assert_eq!(reselect(Some(&SandboxId::new("a")), &[]), None);
    }

    #[test]
    fn shell_argv_rejects_blank_and_wraps_in_sh() {
        assert_eq!(shell_argv("   "), None);
        assert_eq!(
            shell_argv(" echo hi | wc -c "),
            Some(vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo hi | wc -c".into()
            ])
        );
    }

    #[test]
    fn exit_summary_reports_timeout_signal_and_truncation() {
        let mut exit = ExecExitStatus {
            code: Some(0),
            timed_out: false,
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert_eq!(format_exit(&exit), "exit 0");
        exit.code = None;
        exit.stderr_truncated = true;
        assert_eq!(format_exit(&exit), "killed by signal, stderr truncated");
        exit.timed_out = true;
        assert_eq!(
            format_exit(&exit),
            "timed out (deadline reached), stderr truncated"
        );
    }

    #[test]
    fn chunks_split_into_lines_per_stream_without_breaking_utf8() {
        let mut log = OutputLog::default();
        let word = "chào\n".as_bytes();
        // Split inside the two-byte 'à' and interleave stderr in between.
        log.push_chunk(ClientOutputKind::Stdout, &word[..3]);
        log.push_chunk(ClientOutputKind::Stderr, b"warn\r\n");
        log.push_chunk(ClientOutputKind::Stdout, &word[3..]);
        log.push_chunk(ClientOutputKind::Stdout, b"tail");
        assert_eq!(
            texts(&log),
            vec![(Tone::Stderr, "warn"), (Tone::Stdout, "chào")]
        );
        log.flush();
        assert_eq!(texts(&log).last(), Some(&(Tone::Stdout, "tail")));
    }

    #[test]
    fn output_is_sanitized_and_bounded() {
        let mut log = OutputLog::default();
        log.push_chunk(
            ClientOutputKind::Stdout,
            b"\x1b[31mred\x1b[0m\x1b]0;title\x07\n",
        );
        assert_eq!(texts(&log), vec![(Tone::Stdout, "red")]);

        log.push_chunk(
            ClientOutputKind::Stdout,
            &vec![b'x'; MAX_PENDING_LINE_BYTES],
        );
        assert_eq!(
            log.lines().count(),
            2,
            "an over-long unterminated line is flushed"
        );

        for i in 0..MAX_OUTPUT_LINES + 5 {
            log.push(Tone::Info, &format!("line {i}"));
        }
        assert_eq!(log.lines().count(), MAX_OUTPUT_LINES);
        assert_eq!(log.lines().next().map(|(_, t)| t.as_str()), Some("line 5"));
    }
}
