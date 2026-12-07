//! UI-agnostic helpers shared by interactive consoles (`sandbox-cli tui`, `sandbox-desktop`):
//! spawn presets, guest Podman listing, exec request defaults and untrusted-text sanitizing.

use std::collections::BTreeMap;
use std::time::Duration;

use sandbox_core::{
    AccelerationPolicy, ExecRequest, ExecTarget, IsolationMode, NetworkPolicy, ResourceBudget,
    SandboxSpec,
};

use crate::ControlEndpoint;

/// Per-stream output budget for console-issued exec requests.
pub const EXEC_BUDGET_BYTES: u64 = 1024 * 1024;

/// Spawn shapes offered by interactive consoles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnPreset {
    WarmIsolated,
    ContainerIsolated,
    ContainerInternet,
}

impl SpawnPreset {
    pub const ALL: [Self; 3] = [
        Self::WarmIsolated,
        Self::ContainerIsolated,
        Self::ContainerInternet,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::WarmIsolated => {
                "[1] Warm-Pool Isolated  (1 vCPU, 256 MiB RAM, 512 MiB disk, 300s TTL)"
            }
            Self::ContainerIsolated => {
                "[2] Container Isolated  (2 vCPU, 768 MiB RAM, 1024 MiB disk, air-gapped)"
            }
            Self::ContainerInternet => {
                "[3] Container Internet  (2 vCPU, 768 MiB RAM, 1024 MiB disk, HostEgressProxy)"
            }
        }
    }

    pub fn to_spec(self) -> SandboxSpec {
        match self {
            Self::WarmIsolated => SandboxSpec {
                isolation: IsolationMode::VmRequired,
                acceleration: AccelerationPolicy::Preferred,
                network: NetworkPolicy::Isolated,
                budget: ResourceBudget {
                    guest_vcpus: 1,
                    host_cpu_quota_Millicores: None,
                    guest_ram_mb: 256,
                    host_rss_budget_mb: Some(512),
                    virtual_disk_mb: 512,
                    host_storage_budget_mb: 1024,
                },
                lease_ttl: Duration::from_secs(300),
            },
            Self::ContainerIsolated => SandboxSpec {
                isolation: IsolationMode::VmRequired,
                acceleration: AccelerationPolicy::Preferred,
                network: NetworkPolicy::Isolated,
                budget: ResourceBudget {
                    guest_vcpus: 2,
                    host_cpu_quota_Millicores: None,
                    guest_ram_mb: 768,
                    host_rss_budget_mb: Some(1024),
                    virtual_disk_mb: 1024,
                    host_storage_budget_mb: 2048,
                },
                lease_ttl: Duration::from_secs(600),
            },
            Self::ContainerInternet => SandboxSpec {
                isolation: IsolationMode::VmRequired,
                acceleration: AccelerationPolicy::Preferred,
                network: NetworkPolicy::InternetOnly,
                budget: ResourceBudget {
                    guest_vcpus: 2,
                    host_cpu_quota_Millicores: None,
                    guest_ram_mb: 768,
                    host_rss_budget_mb: Some(1024),
                    virtual_disk_mb: 1024,
                    host_storage_budget_mb: 2048,
                },
                lease_ttl: Duration::from_secs(600),
            },
        }
    }
}

/// One guest Podman container, sanitized for display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerRow {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
}

impl ContainerRow {
    pub fn is_running(&self) -> bool {
        self.state.eq_ignore_ascii_case("running")
            || self.status.to_ascii_lowercase().starts_with("up")
    }
}

/// Guest argv listing every Podman container in the tab-separated shape [`parse_podman_ps_tsv`] reads.
pub fn podman_ps_argv() -> Vec<String> {
    [
        "/usr/bin/podman",
        "ps",
        "-a",
        "--noheading",
        "--format",
        "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Parses tab-separated output from `podman ps -a --noheading --format "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}"`.
pub fn parse_podman_ps_tsv(raw: &str) -> Vec<ContainerRow> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(6, '\t');
        let id = parts.next().unwrap_or("").trim().to_owned();
        if id.is_empty() {
            continue;
        }
        let name_raw = parts.next().unwrap_or("").trim();
        let name = if name_raw.is_empty() {
            id.clone()
        } else {
            name_raw.to_owned()
        };
        let image = parts.next().unwrap_or("-").trim().to_owned();
        let state = parts.next().unwrap_or("unknown").trim().to_owned();
        let status = parts.next().unwrap_or("").trim().to_owned();
        let ports_raw = parts.next().unwrap_or("").trim();
        let ports = if ports_raw.is_empty() {
            "-".to_owned()
        } else {
            ports_raw.to_owned()
        };
        rows.push(ContainerRow {
            id: sanitize_terminal_text(&id),
            name: sanitize_terminal_text(&name),
            image: sanitize_terminal_text(&image),
            state: sanitize_terminal_text(&state),
            status: sanitize_terminal_text(&status),
            ports: sanitize_terminal_text(&ports),
        });
    }
    rows
}

/// Strips ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences and raw C0/C1 control characters from untrusted text.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\t' {
            out.push_str("    ");
        } else if ch == '\n' || (!matches!(ch, '\u{0080}'..='\u{009f}') && !ch.is_control()) {
            out.push(ch);
        }
    }
    out
}

/// Builds an [`ExecRequest`] with console defaults: no env/cwd/user override, [`EXEC_BUDGET_BYTES`] per stream.
pub fn build_exec_req(target: ExecTarget, argv: Vec<String>, deadline_secs: u64) -> ExecRequest {
    ExecRequest {
        target,
        argv,
        env: BTreeMap::new(),
        cwd: None,
        user: None,
        deadline: Duration::from_secs(deadline_secs),
        stdout_budget_bytes: EXEC_BUDGET_BYTES,
        stderr_budget_bytes: EXEC_BUDGET_BYTES,
    }
}
/// Endpoint as users type it: `unix:///path` or `\\.\pipe\name`.
pub fn format_endpoint(endpoint: &ControlEndpoint) -> String {
    match endpoint {
        ControlEndpoint::UnixSocket(path) => format!("unix://{}", path.display()),
        ControlEndpoint::NamedPipe(name) => name.clone(),
    }
}

/// Short human label for a network policy (`isolated`, `internet`, `allowlist(N)`, `unrestricted`).
pub fn format_network_short(network: &NetworkPolicy) -> String {
    match network {
        NetworkPolicy::Isolated => "isolated".to_owned(),
        NetworkPolicy::InternetOnly => "internet".to_owned(),
        NetworkPolicy::DomainAllowList { rules } => format!("allowlist({})", rules.len()),
        NetworkPolicy::Unrestricted => "unrestricted".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_podman_ps_tsv_and_detects_running_state() {
        let raw = "\
a1b2c3d4e5f6\tweb-api\tdocker.io/library/nginx:alpine\trunning\tUp 12 seconds\t0.0.0.0:8080->80/tcp
f6e5d4c3b2a1\tjob-1\talpine:3.20\texited\tExited (0) 3 minutes ago\t
";
        let rows = parse_podman_ps_tsv(raw);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "web-api");
        assert!(rows[0].is_running());
        assert_eq!(rows[0].ports, "0.0.0.0:8080->80/tcp");

        assert_eq!(rows[1].name, "job-1");
        assert!(!rows[1].is_running());
        assert_eq!(rows[1].ports, "-");
    }

    #[test]
    fn sanitizes_escape_sequences_and_control_characters() {
        let dirty = "ok\x1b[31mred\x1b[0m\x1b]52;c;cHdu\x07\x1bP1$q\x1b\\\x1b^pm\x07\u{0085}\u{009b}\x08\txin chào";
        assert_eq!(sanitize_terminal_text(dirty), "okred    xin chào");
    }

    #[test]
    fn podman_ps_argv_matches_the_tsv_column_order() {
        let argv = podman_ps_argv();
        assert_eq!(argv[0], "/usr/bin/podman");
        assert_eq!(
            argv.last().map(String::as_str),
            Some("{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}")
        );
    }
}
