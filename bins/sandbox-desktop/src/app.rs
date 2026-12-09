//! The single desktop window: sandbox list, exec bar, guest Podman containers and an output pane.

use std::future::Future;
use std::time::Duration;

use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme as _, Disableable as _, Sizable as _, WindowExt as _,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use sandbox_client::console::{
    build_exec_req, format_network_short, parse_podman_ps_tsv, podman_ps_argv, ContainerRow,
    SpawnPreset,
};
use sandbox_client::{ClientOutputChunk, SandboxClient, SandboxSummaryInfo};
use sandbox_core::{ExecExitStatus, ExecRequest, ExecTarget, SandboxError, SandboxId};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::model::{format_exit, format_rss, format_ttl, reselect, shell_argv, OutputLog, Tone};

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const RENEW_TTL: Duration = Duration::from_secs(300);
const EXEC_DEADLINE_SECS: u64 = 300;
const PODMAN_DEADLINE_SECS: u64 = 30;

enum ExecEvent {
    Chunk(ClientOutputChunk),
    Done(Result<ExecExitStatus, SandboxError>),
}

pub struct DesktopApp {
    client: SandboxClient,
    runtime: Handle,
    endpoint_label: SharedString,
    daemon_status: SharedString,
    sandboxes: Vec<SandboxSummaryInfo>,
    selected: Option<SandboxId>,
    containers: Vec<ContainerRow>,
    selected_container: Option<String>,
    log: OutputLog,
    command: Entity<InputState>,
    /// Present while an exec runs; sending on it cancels the remote process.
    exec_cancel: Option<mpsc::Sender<()>>,
    refreshing: bool,
    /// Last known daemon reachability; `None` until the first refresh answers.
    connected: Option<bool>,
    _refresh_loop: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl DesktopApp {
    pub fn new(
        client: SandboxClient,
        runtime: Handle,
        endpoint_label: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let command =
            cx.new(|cx| InputState::new(window, cx).placeholder("Shell command, e.g. uname -a"));
        let on_enter = cx.subscribe_in(&command, window, |this, _, event, _, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.run_command(ExecTarget::Guest, cx);
            }
        });
        let refresh_loop = cx.spawn(async move |this, cx| loop {
            if this.update(cx, |this, cx| this.refresh(cx)).is_err() {
                break;
            }
            cx.background_executor().timer(REFRESH_INTERVAL).await;
        });
        let mut log = OutputLog::default();
        log.push(
            Tone::Info,
            &format!("Connecting to sandboxd at {endpoint_label}"),
        );
        Self {
            client,
            runtime,
            endpoint_label: endpoint_label.into(),
            daemon_status: "connecting…".into(),
            sandboxes: Vec::new(),
            selected: None,
            containers: Vec::new(),
            selected_container: None,
            log,
            command,
            exec_cancel: None,
            refreshing: false,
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
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        let client = self.client.clone();
        self.call(
            cx,
            async move {
                let status = client.status().await?;
                let sandboxes = client.list_sandboxes().await?;
                Ok((status, sandboxes))
            },
            |this, result, _| {
                this.refreshing = false;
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
                        this.selected = reselect(this.selected.as_ref(), &sandboxes);
                        this.sandboxes = sandboxes;
                    }
                    Err(err) => {
                        // Log only the transition so a stopped daemon does not flood the pane.
                        if this.connected != Some(false) {
                            this.log.push(
                                Tone::Error,
                                &format!(
                                    "Cannot reach sandboxd at {}: {err}. Start `sandboxd serve` or pass --endpoint / MINIPOD_ENDPOINT; retrying every {}s.",
                                    this.endpoint_label,
                                    REFRESH_INTERVAL.as_secs()
                                ),
                            );
                        }
                        this.connected = Some(false);
                        this.daemon_status = "disconnected".into();
                        this.sandboxes.clear();
                        this.selected = None;
                    }
                }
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
                    this.selected = Some(lease.id);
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
        let req = build_exec_req(ExecTarget::Guest, podman_ps_argv(), PODMAN_DEADLINE_SECS);
        self.call(
            cx,
            async move { client.exec_collect(&id, req).await },
            |this, result, _| match result {
                Ok(out) if out.exit.code == Some(0) => {
                    this.containers = parse_podman_ps_tsv(&String::from_utf8_lossy(&out.stdout));
                    if !this
                        .containers
                        .iter()
                        .any(|c| Some(&c.id) == this.selected_container.as_ref())
                    {
                        this.selected_container = this.containers.first().map(|c| c.id.clone());
                    }
                }
                Ok(out) => this.log.push(
                    Tone::Error,
                    &format!(
                        "podman ps failed ({}): {}",
                        format_exit(&out.exit),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ),
                Err(err) => this
                    .log
                    .push(Tone::Error, &format!("podman ps failed: {err}")),
            },
        );
    }

    fn confirm_remove_container(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(container) = self.selected_container.clone() else {
            return;
        };
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let container = container.clone();
            alert
                .title(format!("Remove container {container}?"))
                .description("Runs podman rm -f inside the sandbox.")
                .confirm()
                .ok_text("Remove")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, _, cx| {
                    let container = container.clone();
                    view.update(cx, |this, cx| {
                        this.run_podman(&["rm", "-f", &container], cx)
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
            .children(
                SpawnPreset::ALL
                    .into_iter()
                    .enumerate()
                    .map(|(ix, preset)| {
                        let label = ["Spawn warm", "Spawn container", "Spawn + internet"][ix];
                        Button::new(SharedString::from(format!("spawn-{ix}")))
                            .small()
                            .label(label)
                            .tooltip(preset.label())
                            .disabled(!connected)
                            .on_click(
                                cx.listener(move |this, _, _, cx| this.spawn_sandbox(preset, cx)),
                            )
                    }),
            )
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
            .child(toolbar)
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
            .child(div().flex_1().child(Input::new(&self.command)))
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

        let toolbar = h_flex()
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
                let verb = if running { "stop" } else { "start" };
                Button::new("container-toggle")
                    .small()
                    .label(if running { "Stop" } else { "Start" })
                    .disabled(!has_container)
                    .on_click(cx.listener(move |this, _, _, cx| this.run_podman(&[verb, &id], cx)))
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
                    .on_click(
                        cx.listener(|this, _, window, cx| {
                            this.confirm_remove_container(window, cx)
                        }),
                    ),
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
        v_flex()
            .id("output")
            .flex_1()
            .w_full()
            .p_2()
            .text_xs()
            .bg(theme.secondary)
            .rounded_md()
            .overflow_y_scroll()
            .children(lines)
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
                        div()
                            .flex_none()
                            .when(self.connected == Some(false), |status| {
                                status.text_color(theme.danger)
                            })
                            .child(self.daemon_status.clone()),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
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
                    ),
            )
    }
}
