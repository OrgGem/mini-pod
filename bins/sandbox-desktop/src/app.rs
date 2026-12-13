//! The single desktop window: sandbox list, exec bar, guest Podman containers and an output pane.

mod actions;
use sandbox_console::containers::ContainerChange;

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants as _, DropdownButton};
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::menu::PopupMenuItem;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme as _, Disableable as _, Sizable as _, WindowExt as _,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use sandbox_client::console::format_endpoint;
use sandbox_client::console::{build_exec_req, format_network_short, ContainerRow, SpawnPreset};
use sandbox_client::{ClientOutputChunk, ControlEndpoint, SandboxClient, SandboxSummaryInfo};
use sandbox_core::{ExecExitStatus, ExecRequest, ExecTarget, SandboxError, SandboxId};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::config::{self, DesktopConfig, FieldKind, FORM_FIELDS};
use crate::daemon;
use crate::model::{format_exit, format_rss, format_ttl, reselect, shell_argv, OutputLog, Tone};

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const RENEW_TTL: Duration = Duration::from_secs(300);
const EXEC_DEADLINE_SECS: u64 = 300;
const PODMAN_DEADLINE_SECS: u64 = 30;

enum ExecEvent {
    Chunk(ClientOutputChunk),
    Done(Result<ExecExitStatus, SandboxError>),
}

/// What `main` resolved before the window opened.
pub struct Launch {
    pub endpoint: ControlEndpoint,
    /// `--endpoint` flag; it keeps priority over the saved endpoint after Settings are saved.
    pub cli_endpoint: Option<ControlEndpoint>,
    pub config: DesktopConfig,
    /// `None` when no config directory could be found; Settings then apply for this run only.
    pub config_path: Option<PathBuf>,
    pub startup_notes: Vec<(Tone, String)>,
    pub runtime: Handle,
}

pub struct DesktopApp {
    client: SandboxClient,
    cli_endpoint: Option<ControlEndpoint>,
    config: DesktopConfig,
    config_path: Option<PathBuf>,
    /// Open Settings form, one input per [`FORM_FIELDS`] row.
    settings: Option<Vec<Entity<InputState>>>,
    action_form: Option<actions::ActionForm>,
    action_busy: bool,
    settings_error: Option<SharedString>,
    /// PID of a `sandboxd` this window started and that has not exited yet.
    daemon_pid: Option<u32>,
    runtime: Handle,
    endpoint_label: SharedString,
    daemon_status: SharedString,
    sandboxes: Vec<SandboxSummaryInfo>,
    selected: Option<SandboxId>,
    containers: Vec<ContainerRow>,
    selected_container: Option<String>,
    log: OutputLog,
    /// Output pane scroll position; it follows new lines while the user is at the bottom.
    output_scroll: ScrollHandle,
    /// Multi-line shell script: grows from one to three visible rows, then scrolls.
    command: Entity<TextareaState>,
    /// Present while an exec runs; sending on it cancels the remote process.
    exec_cancel: Option<mpsc::Sender<()>>,
    refreshes: sandbox_console::SandboxRefresh,
    /// Last known daemon reachability; `None` until the first refresh answers.
    connected: Option<bool>,
    _refresh_loop: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl DesktopApp {
    pub fn new(launch: Launch, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let endpoint_label = format_endpoint(&launch.endpoint);
        let command = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(1, 3)
                .placeholder("Shell command or script (Ctrl+Enter to run), e.g. uname -a")
        });
        // Enter adds a line; Ctrl/Cmd+Enter runs in the guest.
        let on_enter = cx.subscribe_in(&command, window, |this, _, event, _, cx| {
            if matches!(
                event,
                InputEvent::PressEnter {
                    secondary: true,
                    ..
                }
            ) {
                this.run_command(ExecTarget::Guest, cx);
            }
        });
        let refresh_loop = cx.spawn(async move |this, cx| loop {
            if this
                .update(cx, |this, cx| {
                    if !this.refreshes.in_flight() {
                        this.refresh(cx);
                    }
                })
                .is_err()
            {
                break;
            }
            cx.background_executor().timer(REFRESH_INTERVAL).await;
        });
        let mut log = OutputLog::default();
        for (tone, note) in &launch.startup_notes {
            log.push(*tone, note);
        }
        log.push(
            Tone::Info,
            &format!("Connecting to sandboxd at {endpoint_label}"),
        );
        Self {
            client: SandboxClient::new(launch.endpoint),
            cli_endpoint: launch.cli_endpoint,
            config: launch.config,
            config_path: launch.config_path,
            settings: None,
            action_form: None,
            action_busy: false,
            settings_error: None,
            daemon_pid: None,
            runtime: launch.runtime,
            endpoint_label: endpoint_label.into(),
            daemon_status: "connecting…".into(),
            sandboxes: Vec::new(),
            selected: None,
            containers: Vec::new(),
            selected_container: None,
            log,
            output_scroll: ScrollHandle::new(),
            command,
            exec_cancel: None,
            refreshes: Default::default(),
            connected: None,
            _refresh_loop: refresh_loop,
            _subscriptions: vec![on_enter],
        }
    }

    /// Runs a `sandbox-client` future on the tokio runtime and hands its result back to the view.
    fn call<T, F, D>(&mut self, cx: &mut Context<Self>, future: F, done: D)
    where
        T: Send + 'static,
        F: Future<Output = Result<T, SandboxError>> + Send + 'static,
        D: FnOnce(&mut Self, Result<T, SandboxError>, &mut Context<Self>) + 'static,
    {
        let task = self.runtime.spawn(future);
        cx.spawn(async move |this, cx| {
            let result = task.await.unwrap_or_else(|err| {
                Err(SandboxError::Internal(format!("client task failed: {err}")))
            });
            this.update(cx, |this, cx| {
                done(this, result, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let generation = self.refreshes.begin();
        let client = self.client.clone();
        self.call(
            cx,
            async move {
                let status = client.status().await?;
                let sandboxes = client.list_sandboxes().await?;
                Ok((status, sandboxes))
            },
            move |this, result, _| {
                if !this.refreshes.finish(generation) {
                    return;
                }
                match result {
                    Ok((status, sandboxes)) => {
                        if this.connected != Some(true) {
                            this.log.push(
                                Tone::Info,
                                &format!("Connected to sandboxd {}", status.version),
                            );
                        }
                        this.connected = Some(true);
                        this.daemon_status =
                            format!("sandboxd {} · {} active", status.version, sandboxes.len())
                                .into();
                        let next = reselect(this.selected.as_ref(), &sandboxes);
                        if next != this.selected {
                            this.containers.clear();
                            this.selected_container = None;
                        }
                        this.selected = next;
                        this.sandboxes = sandboxes;
                    }
                    Err(_) if this.daemon_pid.is_some() && this.connected.is_none() => {
                        // A daemon this window just started is still binding its endpoint.
                        this.daemon_status = "starting sandboxd…".into();
                    }
                    Err(err) => {
                        // Log only the transition so a stopped daemon does not flood the pane.
                        if this.connected != Some(false) {
                            this.log.push(
                                Tone::Error,
                                &format!(
                                    "Cannot reach sandboxd at {}: {err}. Use Start sandboxd (paths in Settings) or start `sandboxd serve` yourself; retrying every {}s.",
                                    this.endpoint_label,
                                    REFRESH_INTERVAL.as_secs()
                                ),
                            );
                            this.daemon_status = "disconnected".into();
                        }
                        this.connected = Some(false);
                        this.sandboxes.clear();
                        this.containers.clear();
                        this.selected_container = None;
                        this.selected = None;
                    }
                }
            },
        );
    }

    /// Forgets the last connection state so the next answer is logged, then polls right away.
    fn reconnect(&mut self, cx: &mut Context<Self>) {
        self.connected = None;
        self.daemon_status = "connecting…".into();
        self.log.push(
            Tone::Info,
            &format!("Connecting to sandboxd at {}", self.endpoint_label),
        );
        self.refresh(cx);
        cx.notify();
    }

    fn switch_endpoint(&mut self, endpoint: ControlEndpoint, cx: &mut Context<Self>) {
        if self.client.endpoint() != &endpoint {
            self.endpoint_label = format_endpoint(&endpoint).into();
            self.client = SandboxClient::new(endpoint);
            self.sandboxes.clear();
            self.selected = None;
            self.containers.clear();
            self.selected_container = None;
        }
        self.reconnect(cx);
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let values = self.config.form_values();
        let inputs = FORM_FIELDS
            .iter()
            .zip(values)
            .map(|((_, hint, _), value)| {
                cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder(*hint)
                        .default_value(value)
                })
            })
            .collect();
        self.settings = Some(inputs);
        self.settings_error = None;
        cx.notify();
    }

    fn save_settings(&mut self, cx: &mut Context<Self>) {
        let Some(inputs) = &self.settings else { return };
        let values: [String; FORM_FIELDS.len()] =
            std::array::from_fn(|ix| inputs[ix].read(cx).value().to_string());
        let config = match DesktopConfig::from_form_values(&values) {
            Ok(config) => config,
            Err(err) => {
                self.settings_error = Some(err.into());
                cx.notify();
                return;
            }
        };
        match &self.config_path {
            Some(path) => match config::save(path, &config) {
                Ok(()) => self
                    .log
                    .push(Tone::Info, &format!("Settings saved to {}", path.display())),
                Err(err) => {
                    self.settings_error = Some(err.into());
                    cx.notify();
                    return;
                }
            },
            None => self.log.push(
                Tone::Error,
                "No config directory (APPDATA / HOME); settings apply to this window only",
            ),
        }
        self.config = config;
        self.settings = None;
        self.settings_error = None;
        match config::resolve_endpoint(self.cli_endpoint.clone(), &self.config, &|key| {
            std::env::var(key).ok()
        }) {
            Ok(endpoint) => self.switch_endpoint(endpoint, cx),
            Err(err) => self.log.push(Tone::Error, &format!("Endpoint: {err}")),
        }
        cx.notify();
    }

    fn browse(&mut self, ix: usize, kind: FieldKind, window: &mut Window, cx: &mut Context<Self>) {
        let Some(input) = self
            .settings
            .as_ref()
            .and_then(|inputs| inputs.get(ix))
            .cloned()
        else {
            return;
        };
        self.pick_path(
            input,
            FORM_FIELDS[ix].0,
            kind == FieldKind::File,
            kind == FieldKind::Directory,
            window,
            cx,
        );
    }

    fn pick_path(
        &self,
        input: Entity<InputState>,
        label: &'static str,
        files: bool,
        directories: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files,
            directories,
            multiple: false,
            prompt: Some(label.into()),
        });
        cx.spawn_in(window, async move |_, cx| {
            if let Ok(Ok(Some(paths))) = picked.await {
                if let Some(path) = paths.into_iter().next() {
                    input
                        .update_in(cx, |state, window, cx| {
                            state.set_value(path.display().to_string(), window, cx)
                        })
                        .ok();
                }
            }
        })
        .detach();
    }

    fn start_daemon(&mut self, cx: &mut Context<Self>) {
        // Make the daemon listen exactly where this window connects.
        let mut launch_config = self.config.clone();
        if launch_config.endpoint.is_empty() {
            launch_config.endpoint = self.endpoint_label.to_string();
        }
        let (exe, args) = match launch_config.daemon_command() {
            Ok(command) => command,
            Err(err) => {
                self.log.push(
                    Tone::Error,
                    &format!("Cannot start sandboxd: {err}. Open Settings."),
                );
                cx.notify();
                return;
            }
        };
        let log_path = self
            .config_path
            .as_deref()
            .map(daemon::log_path)
            .unwrap_or_else(|| std::env::temp_dir().join("minipod-sandboxd.log"));
        self.log.push(
            Tone::Info,
            &format!("Starting {} {}", exe.display(), args.join(" ")),
        );
        let mut child = match daemon::launch(&exe, &args, &log_path) {
            Ok(child) => child,
            Err(err) => {
                self.log.push(Tone::Error, &err);
                cx.notify();
                return;
            }
        };
        let pid = child.id();
        self.daemon_pid = Some(pid);
        self.log.push(
            Tone::Info,
            &format!(
                "sandboxd started (pid {pid}); its output goes to {}",
                log_path.display()
            ),
        );
        let (exit_tx, mut exit_rx) = mpsc::channel::<(bool, String)>(1);
        std::thread::Builder::new()
            .name("sandboxd-wait".to_owned())
            .spawn(move || {
                let status = match child.wait() {
                    Ok(status) => (status.success(), status.to_string()),
                    Err(err) => (false, format!("unknown ({err})")),
                };
                let _ = exit_tx.blocking_send(status);
            })
            .ok();
        let log_label = log_path.display().to_string();
        cx.spawn(async move |this, cx| {
            if let Some((success, status)) = exit_rx.recv().await {
                this.update(cx, |this, cx| {
                    if this.daemon_pid == Some(pid) {
                        this.daemon_pid = None;
                    }
                    this.log.push(
                        if success { Tone::Info } else { Tone::Error },
                        &format!("sandboxd (pid {pid}) exited: {status}; see {log_label}"),
                    );
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();
        self.reconnect(cx);
    }

    fn confirm_stop_daemon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        let endpoint = self.endpoint_label.clone();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            alert
                .title(format!("Stop sandboxd at {endpoint}?"))
                .description("The daemon shuts down; its sandboxes stop with it.")
                .confirm()
                .ok_text("Stop")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, _, cx| {
                    view.update(cx, |this, cx| this.stop_daemon(cx)).ok();
                    true
                })
        });
    }

    fn stop_daemon(&mut self, cx: &mut Context<Self>) {
        let client = self.client.clone();
        self.call(
            cx,
            async move { client.shutdown().await },
            |this, result, _| match result {
                Ok(()) => {
                    this.log.push(Tone::Info, "sandboxd acknowledged shutdown");
                    // Stopped on purpose: show it as stopped instead of logging a connect error.
                    this.connected = Some(false);
                    this.daemon_status = "stopped".into();
                    this.sandboxes.clear();
                    this.selected = None;
                }
                Err(err) => this.log.push(Tone::Error, &format!("Stop failed: {err}")),
            },
        );
    }

    fn select_sandbox(&mut self, id: SandboxId, cx: &mut Context<Self>) {
        if self.selected.as_ref() != Some(&id) {
            self.selected = Some(id);
            self.containers.clear();
            self.selected_container = None;
            cx.notify();
        }
    }

    fn spawn_sandbox(&mut self, preset: SpawnPreset, cx: &mut Context<Self>) {
        self.log
            .push(Tone::Info, &format!("Spawning {}", preset.label()));
        let client = self.client.clone();
        self.call(
            cx,
            async move { client.spawn(preset.to_spec()).await },
            |this, result, cx| match result {
                Ok(lease) => {
                    this.log.push(Tone::Info, &format!("Spawned {}", lease.id));
                    this.select_sandbox(lease.id, cx);
                    this.refresh(cx);
                }
                Err(err) => this.log.push(Tone::Error, &format!("Spawn failed: {err}")),
            },
        );
    }

    fn renew_selected(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let client = self.client.clone();
        let label = id.to_string();
        self.call(
            cx,
            async move { client.renew_lease(&id, RENEW_TTL).await },
            move |this, result, cx| match result {
                Ok(()) => {
                    this.log.push(
                        Tone::Info,
                        &format!("Renewed {label} for {}s", RENEW_TTL.as_secs()),
                    );
                    this.refresh(cx);
                }
                Err(err) => this
                    .log
                    .push(Tone::Error, &format!("Renew {label} failed: {err}")),
            },
        );
    }

    fn confirm_destroy(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let id = id.clone();
            alert
                .title(format!("Destroy sandbox {id}?"))
                .description("The VM is stopped and its disks are deleted.")
                .confirm()
                .ok_text("Destroy")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, _, cx| {
                    let id = id.clone();
                    view.update(cx, |this, cx| this.destroy(id, cx)).ok();
                    true
                })
        });
    }

    fn destroy(&mut self, id: SandboxId, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let label = id.to_string();
        self.call(
            cx,
            async move { client.destroy(&id).await },
            move |this, result, cx| match result {
                Ok(status) => {
                    this.log
                        .push(Tone::Info, &format!("Destroyed {label}: {status:?}"));
                    this.refresh(cx);
                }
                Err(err) => this
                    .log
                    .push(Tone::Error, &format!("Destroy {label} failed: {err}")),
            },
        );
    }

    fn run_command(&mut self, target: ExecTarget, cx: &mut Context<Self>) {
        let line = self.command.read(cx).value().to_string();
        let Some(argv) = shell_argv(&line) else {
            return;
        };
        self.start_exec(build_exec_req(target, argv, EXEC_DEADLINE_SECS), cx);
    }

    fn change_container(
        &mut self,
        change: ContainerChange,
        container: String,
        cx: &mut Context<Self>,
    ) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        if self.action_busy {
            return;
        }
        self.action_busy = true;
        let client = self.client.clone();
        let endpoint = client.endpoint().clone();
        let target = id.clone();
        self.call(
            cx,
            async move { change.apply(&client, &target, &container).await },
            move |this, result, cx| {
                this.action_busy = false;
                if this.client.endpoint() != &endpoint {
                    return;
                }
                match result {
                    Ok(()) => this
                        .log
                        .push(Tone::Info, &format!("{change:?} completed in {id}")),
                    Err(error) => this.log.push(Tone::Error, &error.to_string()),
                }
                if this.selected.as_ref() == Some(&id) {
                    this.refresh_containers(cx);
                }
                this.refresh(cx);
            },
        );
    }

    fn run_podman(&mut self, args: &[&str], cx: &mut Context<Self>) {
        let mut argv = vec!["/usr/bin/podman".to_owned()];
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        self.start_exec(
            build_exec_req(ExecTarget::Guest, argv, PODMAN_DEADLINE_SECS),
            cx,
        );
    }

    /// Streams one exec into the output pane; only one runs at a time.
    fn start_exec(&mut self, req: ExecRequest, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            self.log.push(Tone::Error, "Select a sandbox first");
            cx.notify();
            return;
        };
        if self.exec_cancel.is_some() {
            return;
        }
        let where_ = match &req.target {
            ExecTarget::Guest => id.to_string(),
            ExecTarget::Container { id_or_name } => format!("{id}/{id_or_name}"),
        };
        self.log
            .push(Tone::Info, &format!("$ [{where_}] {}", req.argv.join(" ")));

        let (event_tx, mut event_rx) = mpsc::channel::<ExecEvent>(64);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<()>(1);
        self.exec_cancel = Some(cancel_tx);
        let client = self.client.clone();
        self.runtime.spawn(async move {
            let mut stream = match client.exec_stream(&id, req).await {
                Ok(stream) => stream,
                Err(err) => {
                    let _ = event_tx.send(ExecEvent::Done(Err(err))).await;
                    return;
                }
            };
            stream.close_stdin();
            loop {
                tokio::select! {
                    chunk = stream.next_output() => match chunk {
                        Some(chunk) => {
                            if event_tx.send(ExecEvent::Chunk(chunk)).await.is_err() {
                                let _ = stream.cancel();
                                return;
                            }
                        }
                        None => break,
                    },
                    Some(()) = cancel_rx.recv() => {
                        let _ = stream.cancel();
                    }
                }
            }
            let _ = event_tx
                .send(ExecEvent::Done(stream.wait_exit().await))
                .await;
        });
        cx.spawn(async move |this, cx| {
            while let Some(event) = event_rx.recv().await {
                let applied = this.update(cx, |this, cx| {
                    this.apply_exec_event(event);
                    cx.notify();
                });
                if applied.is_err() {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    fn apply_exec_event(&mut self, event: ExecEvent) {
        match event {
            ExecEvent::Chunk(chunk) => self.log.push_chunk(chunk.stream, &chunk.data),
            ExecEvent::Done(result) => {
                self.log.flush();
                match result {
                    Ok(exit) => self
                        .log
                        .push(Tone::Info, &format!("[{}]", format_exit(&exit))),
                    Err(err) => self.log.push(Tone::Error, &format!("Exec failed: {err}")),
                }
                self.exec_cancel = None;
            }
        }
    }

    fn cancel_exec(&mut self) {
        if let Some(cancel) = &self.exec_cancel {
            let _ = cancel.try_send(());
            self.log.push(Tone::Info, "Cancel requested");
        }
    }

    fn refresh_containers(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let client = self.client.clone();
        let target = id.clone();
        let endpoint = client.endpoint().clone();
        self.call(
            cx,
            async move {
                sandbox_console::containers::query_podman_containers(&client, &id)
                    .await
                    .map_err(SandboxError::Transport)
            },
            move |this, result, _| {
                if this.selected.as_ref() != Some(&target) || this.client.endpoint() != &endpoint {
                    return;
                }
                match result {
                    Ok(rows) => {
                        this.containers = rows;
                        if this.selected_container_row().is_none() {
                            this.selected_container = this.containers.first().map(|c| c.id.clone());
                        }
                    }
                    Err(err) => this
                        .log
                        .push(Tone::Error, &format!("List containers: {err}")),
                }
            },
        );
    }

    fn confirm_remove_container(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(container) = self.selected_container.clone() else {
            return;
        };
        let target = self.selected.clone();
        let endpoint = self.client.endpoint().clone();
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let target = target.clone();
            let endpoint = endpoint.clone();
            let container = container.clone();
            alert
                .title(format!("Remove container {container}?"))
                .description("Force removes the container and releases its forwarded ports.")
                .confirm()
                .ok_text("Remove")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, _, cx| {
                    let container = container.clone();
                    view.update(cx, |this, cx| {
                        if this.selected == target && this.client.endpoint() == &endpoint {
                            this.change_container(ContainerChange::Remove, container, cx);
                        }
                    })
                    .ok();
                    true
                })
        });
    }

    fn selected_container_row(&self) -> Option<&ContainerRow> {
        let id = self.selected_container.as_ref()?;
        self.containers.iter().find(|c| &c.id == id)
    }

    fn render_sandboxes(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let has_selection = self.selected.is_some();
        let connected = self.connected == Some(true);
        let toolbar = h_flex()
            .gap_1()
            .flex_wrap()
            .child({
                let view = cx.entity().downgrade();
                DropdownButton::new("spawn")
                    .small()
                    .disabled(!connected)
                    .button(
                        Button::new("spawn-default")
                            .label("Spawn warm")
                            .tooltip(SpawnPreset::WarmIsolated.label())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spawn_sandbox(SpawnPreset::WarmIsolated, cx)
                            })),
                    )
                    .dropdown_menu(move |menu, _, _| {
                        SpawnPreset::ALL.into_iter().fold(menu, |menu, preset| {
                            let view = view.clone();
                            menu.item(PopupMenuItem::new(preset.label()).on_click(
                                move |_, _, cx| {
                                    view.update(cx, |this, cx| this.spawn_sandbox(preset, cx))
                                        .ok();
                                },
                            ))
                        })
                    })
            })
            .child(
                Button::new("renew")
                    .small()
                    .label("Renew +300s")
                    .disabled(!has_selection)
                    .on_click(cx.listener(|this, _, _, cx| this.renew_selected(cx))),
            )
            .child(
                Button::new("destroy")
                    .small()
                    .danger()
                    .label("Destroy")
                    .disabled(!has_selection)
                    .on_click(cx.listener(|this, _, window, cx| this.confirm_destroy(window, cx))),
            );

        let rows = self.sandboxes.iter().map(|sbx| {
            let selected = self.selected.as_ref() == Some(&sbx.id);
            let id = sbx.id.clone();
            v_flex()
                .id(SharedString::from(format!("sbx-{}", sbx.id)))
                .px_2()
                .py_1()
                .rounded_md()
                .when(selected, |row| row.bg(theme.list_active))
                .on_click(cx.listener(move |this, _, _, cx| this.select_sandbox(id.clone(), cx)))
                .child(
                    h_flex()
                        .justify_between()
                        .child(sbx.id.to_string())
                        .child(if sbx.alive { "alive" } else { "exited" }),
                )
                .child(
                    h_flex()
                        .gap_3()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!("net {}", format_network_short(&sbx.network)))
                        .child(format!("ttl {}", format_ttl(sbx.remaining_ttl_ms)))
                        .child(format!(
                            "rss {}",
                            format_rss(sbx.live_rss_bytes, sbx.host_rss_budget_mb)
                        ))
                        .when_some(sbx.docker_endpoint.as_ref(), |row, ep| {
                            row.child(format!("docker {ep}"))
                        }),
                )
        });

        v_flex()
            .w(px(520.))
            .flex_none()
            .h_full()
            .gap_2()
            .p_2()
            .border_r_1()
            .border_color(theme.border)
            .child("Sandboxes")
            .child(toolbar.child(self.actions_menu(cx)))
            .child(
                v_flex()
                    .id("sandbox-list")
                    .flex_1()
                    .gap_1()
                    .overflow_y_scroll()
                    .children(rows)
                    .when(self.sandboxes.is_empty(), |list| {
                        list.child(
                            div()
                                .text_color(theme.muted_foreground)
                                .child("No sandboxes. Spawn one above."),
                        )
                    }),
            )
    }

    fn render_exec_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let running = self.exec_cancel.is_some();
        let ready = self.selected.is_some() && !running;
        h_flex()
            .gap_2()
            .items_start()
            .child(div().flex_1().child(Textarea::new(&self.command)))
            .child(
                Button::new("run")
                    .primary()
                    .label("Run in guest")
                    .disabled(!ready)
                    .on_click(
                        cx.listener(|this, _, _, cx| this.run_command(ExecTarget::Guest, cx)),
                    ),
            )
            .child(
                Button::new("cancel")
                    .label("Cancel")
                    .disabled(!running)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cancel_exec();
                        cx.notify();
                    })),
            )
    }

    fn render_containers(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let ready = self.selected.is_some() && self.exec_cancel.is_none();
        let container = self.selected_container_row().cloned();
        let has_container = ready && container.is_some();
        let running = container.as_ref().is_some_and(ContainerRow::is_running);
        let container_id = container.map(|c| c.id).unwrap_or_default();

        let toolbar =
            h_flex()
                .gap_1()
                .child(
                    Button::new("containers-refresh")
                        .small()
                        .label("Refresh")
                        .disabled(!ready)
                        .on_click(cx.listener(|this, _, _, cx| this.refresh_containers(cx))),
                )
                .child({
                    let id = container_id.clone();
                    Button::new("container-logs")
                        .small()
                        .label("Logs")
                        .disabled(!has_container)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.run_podman(&["logs", "--tail", "100", &id], cx)
                        }))
                })
                .child({
                    let id = container_id.clone();
                    let change = if running {
                        ContainerChange::Stop
                    } else {
                        ContainerChange::Start
                    };
                    Button::new("container-toggle")
                        .small()
                        .label(if running { "Stop" } else { "Start" })
                        .disabled(!has_container)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.change_container(change, id.clone(), cx)
                        }))
                })
                .child({
                    let id = container_id.clone();
                    Button::new("container-exec")
                        .small()
                        .label("Run command in container")
                        .disabled(!has_container)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.run_command(
                                ExecTarget::Container {
                                    id_or_name: id.clone(),
                                },
                                cx,
                            )
                        }))
                })
                .child(
                    Button::new("container-remove")
                        .small()
                        .danger()
                        .label("Remove")
                        .disabled(!has_container)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_remove_container(window, cx)
                        })),
                );

        let rows = self.containers.iter().map(|c| {
            let selected = self.selected_container.as_ref() == Some(&c.id);
            let id = c.id.clone();
            h_flex()
                .id(SharedString::from(format!("ctr-{}", c.id)))
                .gap_3()
                .px_2()
                .rounded_md()
                .text_sm()
                .when(selected, |row| row.bg(theme.list_active))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected_container = Some(id.clone());
                    cx.notify();
                }))
                .child(div().w(px(160.)).child(c.name.clone()))
                .child(div().w(px(220.)).child(c.image.clone()))
                .child(div().w(px(160.)).child(c.status.clone()))
                .child(c.ports.clone())
        });

        v_flex()
            .gap_2()
            .child("Guest containers (Podman)")
            .child(toolbar)
            .child(
                v_flex()
                    .id("container-list")
                    .max_h(px(180.))
                    .overflow_y_scroll()
                    .children(rows),
            )
    }

    fn render_output(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let lines = self.log.lines().enumerate().map(|(ix, (tone, text))| {
            let color = match tone {
                Tone::Info => theme.muted_foreground,
                Tone::Stdout => theme.foreground,
                Tone::Stderr => theme.warning,
                Tone::Error => theme.danger,
            };
            // Output lines have no domain identity; the index only orders plain text children.
            div()
                .id(("out", ix))
                .w_full()
                .text_color(color)
                .child(text.clone())
        });
        // Follow new output only while already at the bottom, so reading older lines is not
        // interrupted. A few pixels of slack absorb rounding in the last layout.
        let scroll = &self.output_scroll;
        if scroll.offset().y <= -scroll.max_offset().y + px(4.) {
            scroll.scroll_to_bottom();
        }
        div()
            .relative()
            .flex_1()
            // Without min_h_0 the pane grows with its lines instead of scrolling.
            .min_h_0()
            .w_full()
            .bg(theme.secondary)
            .rounded_md()
            .child(
                v_flex()
                    .id("output")
                    .size_full()
                    .p_2()
                    .text_xs()
                    .overflow_y_scroll()
                    .track_scroll(scroll)
                    .children(lines),
            )
            .vertical_scrollbar(scroll)
    }
}

impl Render for DesktopApp {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        v_flex()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                h_flex()
                    .justify_between()
                    .gap_4()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child(format!("mini-pod · {}", self.endpoint_label)),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap_2()
                            .child(
                                div()
                                    .when(self.connected == Some(false), |status| {
                                        status.text_color(theme.danger)
                                    })
                                    .child(self.daemon_status.clone()),
                            )
                            .child(self.render_daemon_buttons(cx)),
                    ),
            )
            .map(|root| match &self.settings {
                Some(inputs) => root.child(self.render_settings(inputs, cx)),
                None => match &self.action_form {
                    Some(form) => root.child(self.render_action_form(form, cx)),
                    None => root.child(self.render_main(cx)),
                },
            })
    }
}

impl DesktopApp {
    fn render_daemon_buttons(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let connected = self.connected == Some(true);
        h_flex()
            .gap_1()
            .child(
                Button::new("connect")
                    .small()
                    .label("Connect")
                    .tooltip("Reconnect to the endpoint now")
                    .on_click(cx.listener(|this, _, _, cx| this.reconnect(cx))),
            )
            .child(
                Button::new("start-daemon")
                    .small()
                    .primary()
                    .label("Start sandboxd")
                    .disabled(connected || self.daemon_pid.is_some())
                    .on_click(cx.listener(|this, _, _, cx| this.start_daemon(cx))),
            )
            .child(
                Button::new("stop-daemon")
                    .small()
                    .label("Stop sandboxd")
                    .disabled(!connected)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.confirm_stop_daemon(window, cx)),
                    ),
            )
            .child(
                Button::new("settings")
                    .small()
                    .label("Settings")
                    .disabled(
                        self.settings.is_some() || self.action_form.is_some() || self.action_busy,
                    )
                    .on_click(cx.listener(|this, _, window, cx| this.open_settings(window, cx))),
            )
    }

    fn render_settings(
        &self,
        inputs: &[Entity<InputState>],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme();
        let location = match &self.config_path {
            Some(path) => format!("Saved to {}", path.display()),
            None => "No config directory found; settings apply to this window only".to_owned(),
        };
        let rows =
            FORM_FIELDS
                .iter()
                .zip(inputs)
                .enumerate()
                .map(|(ix, ((label, _, kind), input))| {
                    let kind = *kind;
                    v_flex().gap_1().child(div().text_sm().child(*label)).child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(input)))
                            .when(kind != FieldKind::Text, |row| {
                                row.child(
                                    Button::new(SharedString::from(format!("browse-{ix}")))
                                        .label("Browse…")
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.browse(ix, kind, window, cx)
                                        })),
                                )
                            }),
                    )
                });
        v_flex()
            .id("settings")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .gap_3()
            .max_w(px(900.))
            .child(div().text_lg().child("Settings"))
            .child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(location),
            )
            .children(rows)
            .when_some(self.settings_error.clone(), |form, err| {
                form.child(div().text_color(theme.danger).child(err))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("settings-save")
                            .primary()
                            .label("Save & connect")
                            .on_click(cx.listener(|this, _, _, cx| this.save_settings(cx))),
                    )
                    .child(
                        Button::new("settings-cancel")
                            .label("Cancel")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings = None;
                                this.settings_error = None;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_main(&self, cx: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .flex_1()
            // Without min_h_0 this row grows with its content and the panes below never scroll.
            .min_h_0()
            .items_start()
            .child(self.render_sandboxes(cx))
            .child(
                v_flex()
                    .flex_1()
                    // Without min_w_0 a long unwrapped output line widens this column.
                    .min_w_0()
                    .h_full()
                    .gap_3()
                    .p_2()
                    .child(self.render_exec_bar(cx))
                    .child(self.render_containers(cx))
                    .child(self.render_output(cx)),
            )
    }
}
