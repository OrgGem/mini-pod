use crate::compose::{
    docker_http_error, docker_json_request, extract_inspected_host_ports,
    format_container_list_ports, insert_port_bindings_json, parse_restart_policy_str,
    parse_short_port, percent_encode_component, split_shell_words, validate_safe_identifier,
};
use crate::image_build::validate_image_tag;
use sandbox_client::console::{
    build_exec_req, parse_podman_ps_tsv, podman_ps_argv, sanitize_terminal_text, ContainerRow,
};
use sandbox_client::{ControlEndpoint, SandboxClient};
use sandbox_core::safe_tar::{apply_open_no_follow, is_symlink_or_reparse};
use sandbox_core::{ExecTarget, SandboxError, SandboxId};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerChange {
    Start,
    Stop,
    Remove,
}

impl ContainerChange {
    fn request(self, container: &str) -> (&'static str, String, u16) {
        let id = percent_encode_component(container);
        match self {
            Self::Start => ("POST", format!("/containers/{id}/start"), 304),
            Self::Stop => ("POST", format!("/containers/{id}/stop?t=3"), 304),
            Self::Remove => ("DELETE", format!("/containers/{id}?force=true"), 404),
        }
    }

    pub async fn apply(
        self,
        client: &SandboxClient,
        sandbox: &SandboxId,
        container: &str,
    ) -> Result<(), SandboxError> {
        let uri = client.ensure_docker_compat(sandbox).await?;
        self.apply_at(&ControlEndpoint::parse(&uri)?, container)
            .await
    }

    async fn apply_at(self, ep: &ControlEndpoint, container: &str) -> Result<(), SandboxError> {
        let (method, path, unchanged) = self.request(container);
        let (status, body) = docker_json_request(ep, method, &path, None).await?;
        if (200..300).contains(&status) || status == unchanged {
            Ok(())
        } else {
            Err(docker_http_error(
                &format!("{self:?} container '{container}'"),
                status,
                &body,
            ))
        }
    }
}

#[test]
fn lifecycle_requests_keep_remove_and_stop_distinct() {
    assert_eq!(
        ContainerChange::Stop.request("abc"),
        ("POST", "/containers/abc/stop?t=3".into(), 304)
    );
    assert_eq!(
        ContainerChange::Remove.request("abc"),
        ("DELETE", "/containers/abc?force=true".into(), 404)
    );
}

pub async fn query_podman_containers(
    client: &SandboxClient,
    sandbox_id: &SandboxId,
) -> Result<Vec<ContainerRow>, String> {
    // If Docker compatibility is already active on this sandbox, query `/containers/json?all=true`
    // so host-forwarded `127.0.0.1:<port>` bindings are reflected accurately.
    if let Ok(sandboxes) = client.list_sandboxes().await {
        if let Some(uri) = sandboxes
            .into_iter()
            .find(|s| &s.id == sandbox_id)
            .and_then(|s| s.docker_endpoint)
        {
            if let Ok(ep) = ControlEndpoint::parse(&uri) {
                if let Ok((200, body)) =
                    docker_json_request(&ep, "GET", "/containers/json?all=true", None).await
                {
                    if let Ok(rows) = parse_docker_containers_json(&body) {
                        return Ok(rows);
                    }
                }
            }
        }
    }

    let req = build_exec_req(ExecTarget::Guest, podman_ps_argv(), 20);
    let out = client
        .exec_collect(sandbox_id, req)
        .await
        .map_err(|e| e.to_string())?;
    if out.exit.code != Some(0) {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if stderr.is_empty() {
            format!("podman ps exited with {:?}", out.exit.code)
        } else {
            stderr
        });
    }
    Ok(parse_podman_ps_tsv(&String::from_utf8_lossy(&out.stdout)))
}

fn parse_docker_containers_json(body: &[u8]) -> Result<Vec<ContainerRow>, SandboxError> {
    let arr: Vec<Value> = serde_json::from_slice(body)
        .map_err(|err| SandboxError::Transport(format!("invalid /containers/json: {err}")))?;
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item["Id"].as_str().unwrap_or("").to_owned();
        if id.is_empty() {
            continue;
        }
        let name = item["Names"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(|n| n.trim_start_matches('/').to_owned())
            .unwrap_or_else(|| id.chars().take(12).collect());
        let image = item["Image"].as_str().unwrap_or("-").to_owned();
        let state = item["State"].as_str().unwrap_or("unknown").to_owned();
        let status = item["Status"].as_str().unwrap_or("").to_owned();
        let ports = format_container_list_ports(&item["Ports"]);
        rows.push(ContainerRow {
            id: sanitize_terminal_text(&id),
            name: sanitize_terminal_text(&name),
            image: sanitize_terminal_text(&image),
            state: sanitize_terminal_text(&state),
            status: sanitize_terminal_text(&status),
            ports: sanitize_terminal_text(&ports),
        });
    }
    Ok(rows)
}

/// Parses safe TUI `podman run` arguments into `(container_name, image, create_json_payload)`
/// without ever invoking a shell, enforcing policy and forwarding `-p` ports via `DockerCompat`.
// shortcut: parses core detached podman-run flags in TUI, use Compose or DOCKER_HOST for volumes/multi-network configs
pub fn parse_tui_run_container_spec(
    raw_args: &str,
) -> Result<(Option<String>, String, Value), SandboxError> {
    parse_container_args(&split_shell_words(raw_args)?)
}

fn parse_container_args(
    tokens: &[String],
) -> Result<(Option<String>, String, Value), SandboxError> {
    if tokens.is_empty() {
        return Err(SandboxError::InvalidSpec(
            "container run arguments must include an image name".to_owned(),
        ));
    }

    let mut name: Option<String> = None;
    let mut ports = Vec::new();
    let mut env = Vec::new();
    let mut workdir: Option<String> = None;
    let mut user: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut entrypoint: Option<String> = None;
    let mut network: Option<String> = None;
    let mut restart = None;
    let mut auto_remove = false;
    let mut idx = 0usize;

    let take_opt_val = |flag: &str, idx: &mut usize| -> Result<String, SandboxError> {
        *idx += 1;
        tokens
            .get(*idx)
            .cloned()
            .ok_or_else(|| SandboxError::InvalidSpec(format!("missing value after '{flag}'")))
    };

    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "--" {
            idx += 1;
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            break;
        }

        if matches!(tok, "-d" | "--detach") {
            idx += 1;
            continue;
        }
        if tok == "--rm" {
            auto_remove = true;
            idx += 1;
            continue;
        }
        if tok == "--privileged"
            || tok.starts_with("--privileged=")
            || matches!(tok, "-v" | "--volume" | "--mount")
            || tok.starts_with("--volume=")
            || tok.starts_with("--mount=")
        {
            return Err(SandboxError::PolicyViolation(format!(
                "flag '{tok}' is forbidden in sandbox container run"
            )));
        }

        let (flag, inline_val) = match tok.split_once('=') {
            Some((f, v)) => (f, Some(v.to_owned())),
            None => (tok, None),
        };
        let next_val = |inline: Option<String>, idx: &mut usize| -> Result<String, SandboxError> {
            match inline {
                Some(v) => Ok(v),
                None => take_opt_val(flag, idx),
            }
        };

        match flag {
            "--name" => {
                let n = next_val(inline_val, &mut idx)?;
                validate_safe_identifier(&n, "container name")?;
                name = Some(n);
            }
            "-p" | "--publish" => {
                let p = next_val(inline_val, &mut idx)?;
                ports.push(parse_short_port(&p, "tui")?);
            }
            "-e" | "--env" => {
                let kv = next_val(inline_val, &mut idx)?;
                if kv.is_empty() || !kv.contains('=') || kv.contains('\0') {
                    return Err(SandboxError::InvalidSpec(format!(
                        "invalid -e/--env '{kv}' (expected KEY=VALUE)"
                    )));
                }
                env.push(kv);
            }
            "-w" | "--workdir" => {
                workdir = Some(next_val(inline_val, &mut idx)?);
            }
            "-u" | "--user" => {
                user = Some(next_val(inline_val, &mut idx)?);
            }
            "--hostname" => {
                hostname = Some(next_val(inline_val, &mut idx)?);
            }
            "--entrypoint" => {
                entrypoint = Some(next_val(inline_val, &mut idx)?);
            }
            "--network" | "--net" => {
                let net = next_val(inline_val, &mut idx)?;
                if net.trim().eq_ignore_ascii_case("host") {
                    return Err(SandboxError::PolicyViolation(
                        "network mode 'host' is forbidden inside sandbox isolation".to_owned(),
                    ));
                }
                network = Some(net);
            }
            "--restart" => {
                let pol = next_val(inline_val, &mut idx)?;
                restart = Some(parse_restart_policy_str(&pol, "tui")?);
            }
            other => {
                return Err(SandboxError::InvalidSpec(format!(
                    "unsupported container run flag '{other}' (supported: -d, --rm, --name, -p, -e, -w, -u, --hostname, --entrypoint, --network, --restart)"
                )));
            }
        }
        idx += 1;
    }

    let image = tokens.get(idx).cloned().ok_or_else(|| {
        SandboxError::InvalidSpec("missing container image in run arguments".to_owned())
    })?;
    validate_image_tag(&image)?;
    let cmd: Vec<String> = tokens[idx + 1..].to_vec();

    let mut root = Map::new();
    root.insert("Image".to_owned(), Value::String(image.clone()));
    if !cmd.is_empty() {
        root.insert("Cmd".to_owned(), json!(cmd));
    }
    if let Some(ep) = entrypoint {
        root.insert("Entrypoint".to_owned(), json!([ep]));
    }
    if !env.is_empty() {
        root.insert("Env".to_owned(), json!(env));
    }
    if let Some(wd) = workdir {
        root.insert("WorkingDir".to_owned(), Value::String(wd));
    }
    if let Some(u) = user {
        root.insert("User".to_owned(), Value::String(u));
    }
    if let Some(hn) = hostname {
        root.insert("Hostname".to_owned(), Value::String(hn));
    }

    let mut hc = Map::new();
    if auto_remove {
        hc.insert("AutoRemove".to_owned(), Value::Bool(true));
    }
    insert_port_bindings_json(&mut root, &mut hc, &ports, &[]);
    if let Some(net) = network {
        hc.insert("NetworkMode".to_owned(), Value::String(net));
    }
    if let Some(r) = restart {
        hc.insert(
            "RestartPolicy".to_owned(),
            json!({
                "Name": r.name,
                "MaximumRetryCount": r.maximum_retry_count,
            }),
        );
    }
    root.insert("HostConfig".to_owned(), Value::Object(hc));

    Ok((name, image, Value::Object(root)))
}

/// Start a newly created container by its returned ID. Never use for an existing container.
pub(crate) async fn start_created_container(
    docker_ep: &ControlEndpoint,
    ctr_id: &str,
) -> Result<(), SandboxError> {
    if let Err(start) = ContainerChange::Start.apply_at(docker_ep, ctr_id).await {
        // Port forwarding can fail after Podman starts the process. Remove only
        // the container this run created, even if its name has since been reused.
        if let Err(cleanup) = ContainerChange::Remove.apply_at(docker_ep, ctr_id).await {
            return Err(SandboxError::Transport(format!(
                "{start}; rollback failed for container '{ctr_id}': {cleanup}"
            )));
        }
        return Err(start);
    }

    Ok(())
}

pub async fn run_container_via_docker_compat(
    client: &SandboxClient,
    sandbox_id: &SandboxId,
    raw_args: &str,
) -> Result<(String, String), SandboxError> {
    run_container_args(client, sandbox_id, &split_shell_words(raw_args)?).await
}

pub async fn run_container_args(
    client: &SandboxClient,
    sandbox_id: &SandboxId,
    args: &[String],
) -> Result<(String, String), SandboxError> {
    let (name_opt, _image, payload) = parse_container_args(args)?;
    let docker_uri = client.ensure_docker_compat(sandbox_id).await?;
    let docker_ep = ControlEndpoint::parse(&docker_uri)?;

    let create_path = match &name_opt {
        Some(n) => format!("/containers/create?name={}", percent_encode_component(n)),
        None => "/containers/create".to_owned(),
    };
    let (cst, cbody) =
        docker_json_request(&docker_ep, "POST", &create_path, Some(&payload)).await?;
    if cst != 201 {
        return Err(docker_http_error("create container", cst, &cbody));
    }
    let created: Value = serde_json::from_slice(&cbody)
        .map_err(|err| SandboxError::Transport(format!("invalid create container JSON: {err}")))?;
    let ctr_id = created["Id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| SandboxError::Transport("create container missing 'Id'".to_owned()))?
        .to_owned();

    start_created_container(&docker_ep, &ctr_id).await?;
    let enc_id = percent_encode_component(&ctr_id);
    let (ist, ibody) = docker_json_request(
        &docker_ep,
        "GET",
        &format!("/containers/{enc_id}/json"),
        None,
    )
    .await?;
    let host_ports = if ist == 200 {
        serde_json::from_slice::<Value>(&ibody)
            .ok()
            .map(|v| extract_inspected_host_ports(&v))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let label = name_opt.unwrap_or_else(|| ctr_id.chars().take(12).collect());
    let ports_summary = if host_ports.is_empty() {
        "detached".to_owned()
    } else {
        host_ports.join(", ")
    };
    Ok((label, ports_summary))
}

pub async fn stream_image_tar_into_podman(
    client: &SandboxClient,
    sandbox_id: &SandboxId,
    host_tar_path: &std::path::Path,
) -> Result<(String, String), String> {
    let path_owned = host_tar_path.to_path_buf();
    let std_file = tokio::task::spawn_blocking(move || -> Result<std::fs::File, String> {
        let meta = std::fs::symlink_metadata(&path_owned)
            .map_err(|e| format!("cannot inspect '{}': {e}", path_owned.display()))?;
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(format!(
                "'{}' must be a regular non-symlink .tar file",
                path_owned.display()
            ));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        apply_open_no_follow(&mut opts);
        let f = opts
            .open(&path_owned)
            .map_err(|e| format!("cannot open '{}': {e}", path_owned.display()))?;
        let open_meta = f
            .metadata()
            .map_err(|e| format!("cannot stat '{}': {e}", path_owned.display()))?;
        if is_symlink_or_reparse(&open_meta) || !open_meta.file_type().is_file() {
            return Err(format!(
                "'{}' must be a regular non-symlink .tar file",
                path_owned.display()
            ));
        }
        Ok(f)
    })
    .await
    .map_err(|e| format!("file open task failed: {e}"))??;

    let file = tokio::fs::File::from_std(std_file);

    let req = build_exec_req(
        ExecTarget::Guest,
        vec!["/usr/bin/podman".to_owned(), "load".to_owned()],
        180,
    );
    let stream = client
        .exec_stream(sandbox_id, req)
        .await
        .map_err(|e| e.to_string())?;
    let collected = stream
        .collect_with_stdin(file)
        .await
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&collected.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&collected.stderr).into_owned();
    if collected.exit.code != Some(0) {
        return Err(if stderr.trim().is_empty() {
            format!("podman load exited with {:?}", collected.exit.code)
        } else {
            stderr.trim().to_owned()
        });
    }
    Ok((stdout, stderr))
}

#[test]
fn literal_command_arguments_are_not_split_again() {
    let (_, _, payload) = parse_container_args(&[
        "alpine".into(),
        "echo".into(),
        "a b".into(),
        "--help".into(),
    ])
    .unwrap();
    assert_eq!(payload["Cmd"], json!(["echo", "a b", "--help"]));
}

#[tokio::test]
async fn image_load_drains_output_while_waiting_for_stdin_credit() {
    use sandbox_client::{
        read_control_frame, write_control_frame, ControlRequest, ControlResponse,
        ExecWireClientMsg, ExecWireEvent,
    };
    use sandbox_core::ExecExitStatus;
    use std::time::Duration;

    const SIZE: usize = 5 * 1024 * 1024;
    let path = std::env::temp_dir().join(format!("mp-load-{}.tar", std::process::id()));
    let file = std::fs::File::create_new(&path).unwrap();
    file.set_len(SIZE as u64).unwrap();
    drop(file);
    let client =
        SandboxClient::with_connector(ControlEndpoint::NamedPipe("mock".into()), |_| async {
            let (client, mut server) = tokio::io::duplex(65536);
            tokio::spawn(async move {
                let frame = read_control_frame(&mut server).await.unwrap().unwrap();
                let ControlRequest::ExecStart { req, .. } =
                    ControlRequest::from_json_bytes(&frame).unwrap()
                else {
                    panic!("expected exec");
                };
                assert_eq!(req.argv, ["/usr/bin/podman", "load"]);
                let started = ControlResponse::ExecStarted {
                    stream_id: 1,
                    stdin_credit: Some(0),
                };
                write_control_frame(&mut server, &started.to_json_bytes().unwrap())
                    .await
                    .unwrap();
                let progress = ExecWireEvent::Stderr { data: vec![b'.'] }
                    .to_json_bytes()
                    .unwrap();
                for _ in 0..300 {
                    write_control_frame(&mut server, &progress).await.unwrap();
                }
                let grant = ExecWireEvent::StdinCredit { bytes: SIZE as u64 };
                write_control_frame(&mut server, &grant.to_json_bytes().unwrap())
                    .await
                    .unwrap();
                let mut received = 0;
                loop {
                    let frame = read_control_frame(&mut server).await.unwrap().unwrap();
                    match ExecWireClientMsg::from_json_bytes(&frame).unwrap() {
                        ExecWireClientMsg::Stdin { data } => received += data.len(),
                        ExecWireClientMsg::StdinEof => break,
                        ExecWireClientMsg::Cancel => panic!("unexpected cancel"),
                    }
                }
                assert_eq!(received, SIZE);
                let exit = ExecWireEvent::Exit(ExecExitStatus {
                    code: Some(0),
                    timed_out: false,
                    stdout_truncated: false,
                    stderr_truncated: false,
                });
                write_control_frame(&mut server, &exit.to_json_bytes().unwrap())
                    .await
                    .unwrap();
            });
            Ok(client)
        });
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        stream_image_tar_into_podman(&client, &SandboxId::new("sb-1"), &path),
    )
    .await;
    std::fs::remove_file(path).unwrap();
    assert_eq!(result.expect("upload stalled").unwrap().1, ".".repeat(300));
}
