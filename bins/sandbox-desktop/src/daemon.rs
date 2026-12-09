//! Starts `sandboxd serve` from the saved settings as a background process.
//!
//! The daemon is a separate long-lived process: it keeps running when the window closes and is
//! stopped through the control endpoint (`Shutdown`), like a daemon started from a terminal.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Spawns `exe args…` with stdout and stderr appended to `log_path`.
pub fn launch(exe: &Path, args: &[String], log_path: &Path) -> Result<Child, String> {
    if !exe.is_file() {
        return Err(format!("sandboxd executable not found: {}", exe.display()));
    }
    if let Some(dir) = log_path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    }
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|err| format!("cannot open {}: {err}", log_path.display()))?;
    let log_err = log
        .try_clone()
        .map_err(|err| format!("cannot open {}: {err}", log_path.display()))?;
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log_err);
    if let Some(dir) = exe.parent() {
        command.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console window pops up next to the desktop app.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map_err(|err| format!("cannot start {}: {err}", exe.display()))
}

/// `sandboxd.log` next to the settings file.
pub fn log_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("sandboxd.log")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_missing_executable_before_touching_the_log() {
        let dir = std::env::temp_dir().join(format!("mp-desktop-daemon-{}", std::process::id()));
        let log = dir.join("sandboxd.log");
        let err = launch(&dir.join("no-such-sandboxd"), &[], &log).unwrap_err();
        assert!(err.contains("not found"));
        assert!(!log.exists());
        assert_eq!(
            log_path(Path::new("cfg").join("desktop.json").as_path()),
            Path::new("cfg").join("sandboxd.log")
        );
    }
}
