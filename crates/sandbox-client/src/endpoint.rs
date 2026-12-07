//! Owner-local default control endpoint shared by `sandbox-cli` and `sandbox-desktop`.

#[cfg(unix)]
use std::path::{Path, PathBuf};

use sandbox_core::SandboxError;

use crate::ControlEndpoint;

/// Computes the platform owner-local default [`ControlEndpoint`] using the provided env lookup.
pub fn default_control_endpoint_with<F>(get_env: &F) -> Result<ControlEndpoint, SandboxError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(ep) = get_env("MINIPOD_ENDPOINT").and_then(|v| {
        let t = v.trim();
        (!t.is_empty()).then(|| t.to_owned())
    }) {
        return ControlEndpoint::parse(&ep);
    }

    #[cfg(windows)]
    {
        let sanitized = get_env("USERNAME")
            .map(|u| {
                u.trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    .take(48)
                    .collect::<String>()
                    .trim_matches('.')
                    .to_owned()
            })
            .unwrap_or_default();
        let pipe_name = if sanitized.is_empty() {
            "minipod-sandboxd".to_owned()
        } else {
            format!("minipod-sandboxd-{sanitized}")
        };
        ControlEndpoint::parse(&format!(r"\\.\pipe\{pipe_name}"))
    }

    #[cfg(unix)]
    {
        const MAX_UNIX_SOCK_BYTES: usize = 103;
        if let Some(xdg) = get_env("XDG_RUNTIME_DIR").and_then(|v| {
            let t = v.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }) {
            let candidate = PathBuf::from(xdg).join("minipod").join("ctl.sock");
            if is_valid_short_unix_socket(&candidate, MAX_UNIX_SOCK_BYTES) {
                return Ok(ControlEndpoint::UnixSocket(candidate));
            }
        }

        let uid = current_unix_uid()?;
        let temp_candidate = std::env::temp_dir()
            .join(format!("minipod-{uid}"))
            .join("ctl.sock");
        if is_valid_short_unix_socket(&temp_candidate, MAX_UNIX_SOCK_BYTES) {
            return Ok(ControlEndpoint::UnixSocket(temp_candidate));
        }

        Ok(ControlEndpoint::UnixSocket(PathBuf::from(format!(
            "/tmp/minipod-{uid}/ctl.sock"
        ))))
    }
}

#[cfg(unix)]
fn is_valid_short_unix_socket(path: &Path, max_bytes: usize) -> bool {
    path.to_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= max_bytes
            && !s.contains('\0')
            && !s.contains(',')
            && !s.contains("..")
    })
}

#[cfg(unix)]
fn current_unix_uid() -> Result<u32, SandboxError> {
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(target_os = "linux")]
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct ProbeCleanup(PathBuf);
    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    let tmp_dir = std::env::temp_dir();
    for _ in 0..8 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_path = tmp_dir.join(format!("mp-cli-uid-{}-{seq}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe_path)
        {
            Ok(file) => {
                let _cleanup = ProbeCleanup(probe_path);
                let meta = file.metadata().map_err(|err| {
                    SandboxError::Internal(format!("failed to read UID probe metadata: {err}"))
                })?;
                return Ok(meta.uid());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(SandboxError::Internal(format!(
                    "failed to determine current UID via temp probe '{}': {err}",
                    probe_path.display()
                )));
            }
        }
    }

    Err(SandboxError::Internal(
        "exhausted retries while creating UID probe file".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_env_endpoint_wins_and_empty_env_falls_back_to_os_default() {
        let custom = if cfg!(windows) {
            r"\\.\pipe\custom-ep"
        } else {
            "/tmp/custom-ep.sock"
        };
        let ep = default_control_endpoint_with(&|k| {
            (k == "MINIPOD_ENDPOINT").then(|| custom.to_owned())
        })
        .unwrap();
        assert_eq!(ep, ControlEndpoint::parse(custom).unwrap());

        let fallback =
            default_control_endpoint_with(&|k| (k == "MINIPOD_ENDPOINT").then(|| "  ".to_owned()))
                .unwrap();
        fallback.validate().unwrap();
    }
}
