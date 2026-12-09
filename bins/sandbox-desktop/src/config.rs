//! Saved launch settings: which daemon endpoint to use and how to start `sandboxd serve`.
//! UI-free and unit tested; `main.rs` (composition root) decides where the file lives.

use std::path::{Path, PathBuf};

use sandbox_client::{default_control_endpoint_with, ControlEndpoint};
use serde_json::{json, Map, Value};

const FILE_NAME: &str = "desktop.json";

/// Every path is optional except the ones `sandboxd serve` needs to verify the runtime bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopConfig {
    /// Empty: `MINIPOD_ENDPOINT`, then the per-user default.
    pub endpoint: String,
    pub sandboxd_path: String,
    pub bundle_dir: String,
    pub pub_key_file: String,
    pub state_dir: String,
    pub qemu_bin: String,
    pub qemu_img_bin: String,
    pub warm_pool_size: u32,
}

impl DesktopConfig {
    /// Defaults for a first run: the state directory `sandboxd` docs recommend.
    pub fn first_run<F: Fn(&str) -> Option<String>>(get_env: &F) -> Self {
        let state_dir = if cfg!(windows) {
            get_env("LOCALAPPDATA").map(|base| format!(r"{base}\minipod\state"))
        } else {
            get_env("HOME").map(|home| format!("{home}/.local/state/minipod"))
        };
        Self {
            state_dir: state_dir.unwrap_or_default(),
            ..Self::default()
        }
    }

    pub fn to_json(&self) -> String {
        let value = json!({
            "endpoint": self.endpoint,
            "sandboxd_path": self.sandboxd_path,
            "bundle_dir": self.bundle_dir,
            "pub_key_file": self.pub_key_file,
            "state_dir": self.state_dir,
            "qemu_bin": self.qemu_bin,
            "qemu_img_bin": self.qemu_img_bin,
            "warm_pool_size": self.warm_pool_size,
        });
        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
    }

    /// Missing keys keep their defaults so older files still load.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|err| format!("invalid settings JSON: {err}"))?;
        let Value::Object(map) = value else {
            return Err("settings JSON must be an object".to_owned());
        };
        let text = |key: &str| -> Result<String, String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(s)) => Ok(s.trim().to_owned()),
                Some(_) => Err(format!("settings field '{key}' must be a string")),
            }
        };
        Ok(Self {
            endpoint: text("endpoint")?,
            sandboxd_path: text("sandboxd_path")?,
            bundle_dir: text("bundle_dir")?,
            pub_key_file: text("pub_key_file")?,
            state_dir: text("state_dir")?,
            qemu_bin: text("qemu_bin")?,
            qemu_img_bin: text("qemu_img_bin")?,
            warm_pool_size: warm_pool_size(&map)?,
        })
    }

    /// Argument list for `sandboxd serve`, or why the daemon cannot be started from these settings.
    pub fn daemon_command(&self) -> Result<(PathBuf, Vec<String>), String> {
        let sandboxd = required_absolute("sandboxd executable", &self.sandboxd_path)?;
        let mut args = vec!["serve".to_owned()];
        for (flag, label, value, required) in [
            ("--bundle-dir", "Bundle directory", &self.bundle_dir, true),
            (
                "--pub-key-file",
                "Public key file",
                &self.pub_key_file,
                true,
            ),
            ("--state-dir", "State directory", &self.state_dir, false),
            ("--qemu-bin", "qemu-system binary", &self.qemu_bin, false),
            (
                "--qemu-img-bin",
                "qemu-img binary",
                &self.qemu_img_bin,
                false,
            ),
        ] {
            if value.is_empty() && !required {
                continue;
            }
            let path = required_absolute(label, value)?;
            args.push(flag.to_owned());
            args.push(path.display().to_string());
        }
        if !self.endpoint.is_empty() {
            ControlEndpoint::parse(&self.endpoint).map_err(|err| err.to_string())?;
            args.push("--endpoint".to_owned());
            args.push(self.endpoint.clone());
        }
        args.push("--warm-pool-size".to_owned());
        args.push(self.warm_pool_size.to_string());
        Ok((sandboxd, args))
    }
}

/// What a settings field holds, which decides whether it gets a file or folder picker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    File,
    Directory,
}

/// Settings form rows in display order: label, hint, kind. Indexes match [`DesktopConfig::form_values`].
pub const FORM_FIELDS: [(&str, &str, FieldKind); 8] = [
    (
        "Daemon endpoint",
        "Empty: MINIPOD_ENDPOINT or the per-user default",
        FieldKind::Text,
    ),
    (
        "sandboxd executable",
        r"e.g. D:\Git\mini-pod\target\release\sandboxd.exe",
        FieldKind::File,
    ),
    (
        "Runtime bundle directory",
        r"e.g. D:\Git\mini-pod\.cache\bundles-src\x86_64",
        FieldKind::Directory,
    ),
    (
        "Bundle public key file",
        r"e.g. D:\Git\mini-pod\.cache\keys\dev-bundle.pub",
        FieldKind::File,
    ),
    (
        "State directory",
        "Empty: MINIPOD_STATE_DIR or the daemon default",
        FieldKind::Directory,
    ),
    (
        "qemu-system binary",
        "Empty: MINIPOD_QEMU_BIN or PATH",
        FieldKind::File,
    ),
    (
        "qemu-img binary",
        "Empty: MINIPOD_QEMU_IMG_BIN or PATH",
        FieldKind::File,
    ),
    (
        "Warm pool size",
        "Pre-booted VMs; 0 needs no QEMU at startup",
        FieldKind::Text,
    ),
];

impl DesktopConfig {
    pub fn form_values(&self) -> [String; FORM_FIELDS.len()] {
        [
            self.endpoint.clone(),
            self.sandboxd_path.clone(),
            self.bundle_dir.clone(),
            self.pub_key_file.clone(),
            self.state_dir.clone(),
            self.qemu_bin.clone(),
            self.qemu_img_bin.clone(),
            self.warm_pool_size.to_string(),
        ]
    }

    /// Parses the settings form; checks only the shape here, paths are checked at daemon start.
    pub fn from_form_values(values: &[String; FORM_FIELDS.len()]) -> Result<Self, String> {
        let [endpoint, sandboxd_path, bundle_dir, pub_key_file, state_dir, qemu_bin, qemu_img_bin, warm] =
            values.clone().map(|v| v.trim().to_owned());
        if !endpoint.is_empty() {
            ControlEndpoint::parse(&endpoint).map_err(|err| format!("Daemon endpoint: {err}"))?;
        }
        let warm_pool_size = if warm.is_empty() {
            0
        } else {
            warm.parse::<u32>()
                .map_err(|_| format!("Warm pool size must be a whole number, got '{warm}'"))?
        };
        Ok(Self {
            endpoint,
            sandboxd_path,
            bundle_dir,
            pub_key_file,
            state_dir,
            qemu_bin,
            qemu_img_bin,
            warm_pool_size,
        })
    }
}

/// `--endpoint` flag, then the saved endpoint, then `MINIPOD_ENDPOINT` / the per-user default.
pub fn resolve_endpoint<F: Fn(&str) -> Option<String>>(
    cli: Option<ControlEndpoint>,
    config: &DesktopConfig,
    get_env: &F,
) -> Result<ControlEndpoint, String> {
    if let Some(endpoint) = cli {
        return Ok(endpoint);
    }
    if !config.endpoint.is_empty() {
        return ControlEndpoint::parse(&config.endpoint).map_err(|err| err.to_string());
    }
    default_control_endpoint_with(get_env).map_err(|err| err.to_string())
}

/// `%APPDATA%\minipod\desktop.json` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere.
pub fn config_path<F: Fn(&str) -> Option<String>>(get_env: &F) -> Option<PathBuf> {
    let non_empty = |key: &str| get_env(key).filter(|v| !v.trim().is_empty());
    let base = if cfg!(windows) {
        PathBuf::from(non_empty("APPDATA")?)
    } else if let Some(xdg) = non_empty("XDG_CONFIG_HOME") {
        PathBuf::from(xdg)
    } else {
        PathBuf::from(non_empty("HOME")?).join(".config")
    };
    Some(base.join("minipod").join(FILE_NAME))
}

/// `Ok(None)` when the file does not exist yet.
pub fn load(path: &Path) -> Result<Option<DesktopConfig>, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => DesktopConfig::from_json(&raw)
            .map(Some)
            .map_err(|err| format!("{}: {err}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// Writes a sibling temp file then renames it, so a crash never leaves a half-written file.
pub fn save(path: &Path, config: &DesktopConfig) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    std::fs::create_dir_all(dir)
        .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, config.to_json())
        .map_err(|err| format!("cannot write {}: {err}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|err| format!("cannot replace {}: {err}", path.display()))
}

fn warm_pool_size(map: &Map<String, Value>) -> Result<u32, String> {
    match map.get("warm_pool_size") {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                "settings field 'warm_pool_size' must be a non-negative integer".to_owned()
            }),
    }
}

fn required_absolute(label: &str, value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{label} is not set (Settings)"));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path: {value}"));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(name: &str) -> String {
        if cfg!(windows) {
            format!(r"C:\mp\{name}")
        } else {
            format!("/mp/{name}")
        }
    }

    fn complete() -> DesktopConfig {
        DesktopConfig {
            sandboxd_path: abs("sandboxd"),
            bundle_dir: abs("bundle"),
            pub_key_file: abs("key.pub"),
            ..DesktopConfig::default()
        }
    }

    #[test]
    fn json_round_trips_and_tolerates_missing_or_wrong_fields() {
        let mut config = complete();
        config.warm_pool_size = 2;
        assert_eq!(DesktopConfig::from_json(&config.to_json()), Ok(config));

        let partial = DesktopConfig::from_json(r#"{"bundle_dir": " /b "}"#).unwrap();
        assert_eq!(partial.bundle_dir, "/b");
        assert_eq!(partial.warm_pool_size, 0);

        assert!(DesktopConfig::from_json("[]").is_err());
        assert!(DesktopConfig::from_json(r#"{"warm_pool_size": -1}"#).is_err());
        assert!(DesktopConfig::from_json(r#"{"state_dir": 5}"#).is_err());
    }

    #[test]
    fn daemon_command_requires_absolute_bundle_paths_and_skips_empty_options() {
        let (exe, args) = complete().daemon_command().unwrap();
        assert_eq!(exe, PathBuf::from(abs("sandboxd")));
        assert_eq!(
            args,
            vec![
                "serve".to_owned(),
                "--bundle-dir".to_owned(),
                abs("bundle"),
                "--pub-key-file".to_owned(),
                abs("key.pub"),
                "--warm-pool-size".to_owned(),
                "0".to_owned(),
            ]
        );

        let mut missing_key = complete();
        missing_key.pub_key_file.clear();
        assert!(missing_key
            .daemon_command()
            .unwrap_err()
            .contains("Public key file"));

        let mut relative = complete();
        relative.state_dir = "state".to_owned();
        assert!(relative.daemon_command().unwrap_err().contains("absolute"));

        let mut bad_endpoint = complete();
        bad_endpoint.endpoint = "tcp://127.0.0.1:1".to_owned();
        assert!(bad_endpoint.daemon_command().is_err());
    }

    #[test]
    fn daemon_command_forwards_endpoint_and_qemu_paths() {
        let mut config = complete();
        config.qemu_bin = abs("qemu-system-x86_64");
        config.endpoint = if cfg!(windows) {
            r"\\.\pipe\mp-test".to_owned()
        } else {
            "/tmp/mp-test.sock".to_owned()
        };
        let (_, args) = config.daemon_command().unwrap();
        let joined = args.join(" ");
        assert!(joined.contains(&format!("--qemu-bin {}", abs("qemu-system-x86_64"))));
        assert!(joined.contains(&format!("--endpoint {}", config.endpoint)));
        assert!(!joined.contains("--qemu-img-bin"));
    }

    #[test]
    fn form_values_round_trip_and_reject_bad_input() {
        let mut config = complete();
        config.warm_pool_size = 3;
        assert_eq!(
            DesktopConfig::from_form_values(&config.form_values()),
            Ok(config.clone())
        );

        let mut padded = config.form_values();
        padded[2] = format!("  {}  ", padded[2]);
        padded[7] = " ".to_owned();
        let parsed = DesktopConfig::from_form_values(&padded).unwrap();
        assert_eq!(parsed.bundle_dir, abs("bundle"));
        assert_eq!(parsed.warm_pool_size, 0, "blank warm pool means 0");

        let mut bad_warm = config.form_values();
        bad_warm[7] = "two".to_owned();
        assert!(DesktopConfig::from_form_values(&bad_warm)
            .unwrap_err()
            .contains("Warm pool"));

        let mut bad_endpoint = config.form_values();
        bad_endpoint[0] = "http://localhost:2375".to_owned();
        assert!(DesktopConfig::from_form_values(&bad_endpoint)
            .unwrap_err()
            .contains("endpoint"));
    }

    #[test]
    fn endpoint_precedence_is_flag_then_saved_then_default() {
        let saved = if cfg!(windows) {
            r"\\.\pipe\saved"
        } else {
            "/tmp/saved.sock"
        };
        let flag = if cfg!(windows) {
            r"\\.\pipe\flag"
        } else {
            "/tmp/flag.sock"
        };
        let config = DesktopConfig {
            endpoint: saved.to_owned(),
            ..DesktopConfig::default()
        };
        let no_env = |_: &str| None;
        let from_flag = resolve_endpoint(
            Some(ControlEndpoint::parse(flag).unwrap()),
            &config,
            &no_env,
        );
        assert_eq!(from_flag, Ok(ControlEndpoint::parse(flag).unwrap()));
        assert_eq!(
            resolve_endpoint(None, &config, &no_env),
            Ok(ControlEndpoint::parse(saved).unwrap())
        );
        assert!(resolve_endpoint(None, &DesktopConfig::default(), &no_env).is_ok());
    }

    #[test]
    fn config_path_follows_platform_conventions() {
        let env = |key: &str| match key {
            "APPDATA" => Some(r"C:\Users\u\AppData\Roaming".to_owned()),
            "HOME" => Some("/home/u".to_owned()),
            _ => None,
        };
        let expected = if cfg!(windows) {
            PathBuf::from(r"C:\Users\u\AppData\Roaming\minipod\desktop.json")
        } else {
            PathBuf::from("/home/u/.config/minipod/desktop.json")
        };
        assert_eq!(config_path(&env), Some(expected));
        assert_eq!(config_path(&|_: &str| None), None);
    }

    #[test]
    fn save_then_load_round_trips_and_missing_file_is_none() {
        let dir = std::env::temp_dir().join(format!("mp-desktop-cfg-{}", std::process::id()));
        let path = dir.join("nested").join(FILE_NAME);
        assert_eq!(load(&path), Ok(None));
        let config = complete();
        save(&path, &config).unwrap();
        assert_eq!(load(&path), Ok(Some(config)));
        assert!(!path.with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
