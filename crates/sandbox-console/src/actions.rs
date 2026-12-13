//! Commands shared by the desktop forms and terminal prompts.
use std::time::Duration;

use sandbox_client::SandboxClient;
use sandbox_core::{SandboxError, SandboxId, SandboxSpec};

use crate::compose::{render_compose, ComposeAction};
use crate::containers::{run_container_via_docker_compat, stream_image_tar_into_podman};
use crate::image_build::{build_image_in_sandbox, ImageBuildSpec};
use crate::options::parse_spawn;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Doctor,
    Inspect,
    Spawn,
    CopyIn,
    CopyOut,
    Docker,
    Run,
    Load,
    Build,
    Up,
    Ps,
    Logs,
    Down,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Text,
    File,
    Directory,
    FileOrDirectory,
}

use InputKind::*;

pub struct Field(pub &'static str, pub &'static str, pub InputKind);

impl Action {
    pub const ALL: [Self; 13] = [
        Self::Doctor,
        Self::Inspect,
        Self::Spawn,
        Self::CopyIn,
        Self::CopyOut,
        Self::Docker,
        Self::Run,
        Self::Load,
        Self::Build,
        Self::Up,
        Self::Ps,
        Self::Logs,
        Self::Down,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Doctor => "Doctor",
            Self::Inspect => "Inspect sandbox",
            Self::Spawn => "Custom sandbox",
            Self::CopyIn => "Copy into guest",
            Self::CopyOut => "Copy to host",
            Self::Docker => "Enable Docker endpoint",
            Self::Run => "Run container",
            Self::Load => "Load image TAR",
            Self::Build => "Build image",
            Self::Up => "Compose up",
            Self::Ps => "Compose ps",
            Self::Logs => "Compose logs",
            Self::Down => "Compose down",
        }
    }

    pub fn requires_selection(self) -> bool {
        !matches!(self, Self::Spawn | Self::Doctor)
    }

    pub fn fields(self) -> &'static [Field] {
        match self {
            Self::Doctor | Self::Inspect | Self::Docker => &[],
            Self::Spawn => &[
                Field("Guest vCPUs", "1", Text),
                Field("Guest RAM (MiB)", "256", Text),
                Field("Virtual disk (MiB)", "512", Text),
                Field("Host storage (MiB)", "1024", Text),
                Field("Host RSS (MiB or auto)", "auto", Text),
                Field("Host CPU (millicores or auto)", "auto", Text),
                Field("Lease (seconds)", "300", Text),
                Field("Acceleration (preferred, required, software)", "preferred", Text),
                Field("Network (isolated, internet, unrestricted, allow:domain:port separated by commas)", "isolated", Text),
            ],
            Self::CopyIn => &[Field("Host file or directory", "", FileOrDirectory), Field("Guest destination", "/workspace", Text)],
            Self::CopyOut => &[Field("Guest source", "/workspace", Text), Field("Host destination directory", "", Directory)],
            Self::Run => &[Field("Run arguments (e.g. --name web -p 8080:80 nginx)", "", Text)],
            Self::Load => &[Field("Host image archive (.tar)", "", File)],
            Self::Build => &[Field("Build context directory", "", Directory), Field("Image tag", "", Text), Field("Dockerfile relative to context", "Dockerfile", Text)],
            Self::Up => &[
                Field("Compose file", "compose.yaml", File),
                Field("Rebuild existing images (yes/no)", "no", Text),
            ],
            Self::Ps | Self::Logs | Self::Down => &[Field("Compose file", "compose.yaml", File)],
        }
    }

    pub async fn execute(
        self,
        client: &SandboxClient,
        selection: Option<&SandboxId>,
        values: &[String],
    ) -> Result<(String, Option<SandboxId>), SandboxError> {
        if self.fields().len() != values.len() || values.iter().any(|s| s.trim().is_empty()) {
            return Err(SandboxError::InvalidSpec("Fill in all fields".into()));
        }
        if self == Self::Doctor {
            return Ok((format!("{:#}", client.doctor().await?), None));
        }
        if self == Self::Spawn {
            let lease = client.spawn(custom_spec(values)?).await?;
            return Ok((format!("Spawned {}", lease.id), Some(lease.id)));
        }
        let id =
            selection.ok_or_else(|| SandboxError::InvalidSpec("Select a sandbox first".into()))?;
        match self {
            Self::Inspect => Ok(format!("{:#}", client.inspect(id).await?)),
            Self::Docker => client.ensure_docker_compat(id).await,
            Self::CopyIn => {
                client.copy_in_path(id, &values[0], &values[1]).await?;
                Ok(format!("Copied {} to {id}:{}", values[0], values[1]))
            }
            Self::CopyOut => {
                let bytes = client.copy_out_to_path(id, &values[0], &values[1]).await?;
                Ok(format!("Copied {bytes} bytes to {}", values[1]))
            }
            Self::Run => {
                let (name, ports) = run_container_via_docker_compat(client, id, &values[0]).await?;
                Ok(format!("Started {name} ({ports})"))
            }
            Self::Load => {
                let (out, err) = stream_image_tar_into_podman(client, id, values[0].as_ref())
                    .await
                    .map_err(SandboxError::Internal)?;
                Ok(format!("Loaded {}\n{out}\n{err}", values[0]))
            }
            Self::Build => {
                let spec = ImageBuildSpec {
                    context_dir: values[0].clone().into(),
                    tags: vec![values[1].clone()],
                    dockerfile: Some(values[2].clone()),
                    build_args: vec![],
                    target: None,
                    no_cache: false,
                    output_tar: None,
                    deadline: Duration::from_secs(300),
                };
                let result = build_image_in_sandbox(client, id, spec, false).await?;
                let output = format!("{}\n{}", result.stdout, result.stderr);
                if result.exit.timed_out || result.exit.code != Some(0) {
                    return Err(SandboxError::Internal(format!("Build failed: {output}")));
                }
                Ok(format!("Built {}\n{output}", values[1]))
            }
            Self::Up | Self::Ps | Self::Logs | Self::Down => {
                let file = Some(values[0].clone().into());
                let action = match self {
                    Self::Up => ComposeAction::Up {
                        file,
                        project: None,
                        build: match values[1].trim().to_ascii_lowercase().as_str() {
                            "yes" | "y" => true,
                            "no" | "n" => false,
                            _ => {
                                return Err(SandboxError::InvalidSpec(
                                    "Rebuild existing images must be yes or no".into(),
                                ))
                            }
                        },
                        deadline: Duration::from_secs(300),
                    },
                    Self::Ps => ComposeAction::Ps {
                        file,
                        project: None,
                    },
                    Self::Logs => ComposeAction::Logs {
                        file,
                        project: None,
                        tail: 100,
                        service: None,
                    },
                    Self::Down => ComposeAction::Down {
                        file,
                        project: None,
                        volumes: false,
                    },
                    _ => unreachable!(),
                };
                let mut output = String::new();
                render_compose(client, id, false, action, false, |_, line| {
                    if output.len() < 1024 * 1024 {
                        output.push_str(&line);
                        output.push('\n');
                        if output.len() >= 1024 * 1024 {
                            output.push_str("[Output limit reached]\n");
                        }
                    }
                })
                .await?;
                Ok(output)
            }
            Self::Spawn | Self::Doctor => unreachable!(),
        }.map(|output| (output, None))
    }
}

fn custom_spec(values: &[String]) -> Result<SandboxSpec, SandboxError> {
    let mut flags = Vec::new();
    let names = [
        "vcpus",
        "ram-mb",
        "disk-mb",
        "storage-mb",
        "rss-mb",
        "cpu-millicores",
        "ttl-secs",
        "accel",
    ];
    for (name, value) in names.into_iter().zip(values) {
        if matches!(name, "rss-mb" | "cpu-millicores") && value == "auto" {
            continue;
        }
        flags.push(format!("--{name}={value}"));
    }
    for rule in values[8].split(',') {
        flags.push(format!("--network={}", rule.trim()));
    }
    parse_spawn(&flags, &mut None, &mut false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox_core::{AccelerationPolicy, NetworkPolicy};

    #[test]
    fn custom_form_preserves_cli_rules_and_rejects_mixed_network_modes() {
        let mut values: Vec<_> = Action::Spawn
            .fields()
            .iter()
            .map(|f| f.1.to_owned())
            .collect();
        let defaults = custom_spec(&values).unwrap();
        assert_eq!(defaults.network, NetworkPolicy::Isolated);
        assert_eq!(defaults.budget.host_rss_budget_mb, None);
        values[7] = "required".into();
        values[8] = "allow:example.org:443,allow:example.net:80".into();
        let spec = custom_spec(&values).unwrap();
        assert_eq!(spec.acceleration, AccelerationPolicy::Required);
        assert!(
            matches!(spec.network, NetworkPolicy::DomainAllowList { rules } if rules.len() == 2)
        );
        values[8] = "isolated,allow:example.org:443".into();
        assert!(custom_spec(&values).is_err());
    }
}
