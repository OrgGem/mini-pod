//! `sandbox-desktop`: GPUI (gpui-kit) desktop console for a running `sandboxd`.
//!
//! Composition root: resolves the control endpoint, owns the tokio runtime that
//! `sandbox-client` needs, and opens the window. It talks to the daemon only through
//! `sandbox-client`; it never links the runtime, VMM or MCP crates.

mod app;
mod config;
mod daemon;
mod model;

use std::process::ExitCode;

use gpui_kit::{px, size, AppContext as _, TaskExt as _, WindowBounds, WindowOptions};
use sandbox_client::ControlEndpoint;

use crate::config::DesktopConfig;
use crate::model::Tone;

const USAGE: &str = "Usage: sandbox-desktop [--endpoint <URI>]

  --endpoint <URI>  Local daemon endpoint (unix://... or npipe://...; env: MINIPOD_ENDPOINT)

Settings (endpoint, how to start sandboxd) are saved in %APPDATA%\\minipod\\desktop.json
(Windows) or $XDG_CONFIG_HOME/minipod/desktop.json (default ~/.config).";

fn parse_endpoint(args: &[String]) -> Result<Option<ControlEndpoint>, String> {
    match args {
        [] => Ok(None),
        [flag, uri] if flag == "--endpoint" => ControlEndpoint::parse(uri)
            .map(Some)
            .map_err(|err| err.to_string()),
        _ => Err(USAGE.to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let cli_endpoint = match parse_endpoint(&args) {
        Ok(endpoint) => endpoint,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let get_env = |key: &str| std::env::var(key).ok();
    let mut startup_notes = Vec::new();
    let config_path = config::config_path(&get_env);
    let config = match config_path.as_deref().map(config::load) {
        Some(Ok(Some(config))) => config,
        Some(Ok(None)) | None => DesktopConfig::first_run(&get_env),
        Some(Err(err)) => {
            startup_notes.push((Tone::Error, format!("Ignoring settings: {err}")));
            DesktopConfig::first_run(&get_env)
        }
    };
    let endpoint = match config::resolve_endpoint(cli_endpoint.clone(), &config, &get_env) {
        Ok(endpoint) => endpoint,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    // sandbox-client spawns tokio tasks, so it needs a tokio runtime next to GPUI's executor.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("sandbox-desktop-io")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("failed to start tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let launch = app::Launch {
        endpoint,
        cli_endpoint,
        config,
        config_path,
        startup_notes,
        runtime: runtime.handle().clone(),
    };

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(None, size(px(1280.), px(800.)), cx)),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, move |window, cx| {
                window.set_window_title("mini-pod");
                cx.new(|cx| app::DesktopApp::new(launch, window, cx))
            })
            .detach_and_log_err(cx);
        });
    drop(runtime);
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_endpoint_flag() {
        assert_eq!(parse_endpoint(&[]), Ok(None));
        let pipe = if cfg!(windows) {
            r"\\.\pipe\x"
        } else {
            "/tmp/x.sock"
        };
        let args = ["--endpoint".to_owned(), pipe.to_owned()];
        assert_eq!(
            parse_endpoint(&args),
            Ok(Some(ControlEndpoint::parse(pipe).unwrap()))
        );
        assert!(parse_endpoint(&["--bogus".to_owned()]).is_err());
    }
}
