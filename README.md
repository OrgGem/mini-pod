# mini-pod

Run untrusted development workloads in a local Linux VM through a Rust SDK,
CLI, MCP tools and a Docker-compatible endpoint. mini-pod owns lifecycle,
bounded execution, file transfer and cleanup; QEMU provides the machine
boundary and Podman runs containers inside the guest.

**Status, 2026-11-30:** [GitHub v0.1.3](https://github.com/OrgGem/mini-pod/releases/tag/v0.1.3)
and [npm v0.1.3](https://www.npmjs.com/package/@orggem/mini-pod/v/0.1.3)
are published. A clean Windows registry installation passed both CLI/daemon
help checks. Workspace **0.1.5** adds the desktop console to the GitHub host release archives. See
[status and evidence](docs/status.md).

For the current source build, see [CLI, TUI and Desktop actions](docs/console-parity.md).

## Documentation

| Document | Use it for |
| --- | --- |
| [User and operations guide](docs/guide.md) | Installation, signed bundles, daemon, CLI, containers, MCP, SDK and recovery |
| [Architecture](docs/architecture.md) | Crate dependencies, runtime flows, trust boundaries and enforcement |
| [Development and verification](docs/development.md) | Builds, tests, live VM fixtures and contribution workflow |
| [Status and evidence](docs/status.md) | Implemented, released, measured, experimental and deferred work |
| [BRD v2.1](BRD.md) | Authoritative contracts, roadmap and release acceptance gates |
| [Agent engineering rules](AGENTS.md) | Repository implementation and review rules |
| [Historical v0.1.0 verification](docs/release-candidate-v0.1.0.md) | Earlier platform/security evidence, scoped to its recorded revisions |
| [npm release procedure](docs/npm-release.md) | Platform packaging and publishing |

## Capabilities and limits

- Isolated Linux VMs on Windows, Linux and macOS, with WHPX/KVM/HVF where
  available. `Preferred` can fall back to TCG without dropping the VM boundary;
  `Required` fails if hardware acceleration is unavailable.
- Copy-in/execute/copy-out, execution deadlines, output budgets, TTL leases,
  crash recovery, admission limits and a pool of fresh pre-booted VMs.
- Owner-only local control, Docker/Testcontainers compatibility for supported
  operations, and Podman socket relay over virtio.
- Isolated networking by default; optional host-proxied Internet/domain
  allowlist egress with host-side DNS/IP checks.
- Signed guest bundles and explicit resource enforcement levels.

The current adapter is QEMU-only; `SharedKernelAllowed` does not select a
working rootless host backend. Docker/BuildKit parity, host TCP control,
live mounts, snapshots, Windows ARM64 and a native macOS VM backend are
not implemented. See [architecture](docs/architecture.md).

## Quick start from source

Install Rust (declared MSRV 1.89; CI uses stable), QEMU with `qemu-img`,
PowerShell 7 and Docker for the guest bundle build. Docker is a build-time
dependency here; normal workloads use Podman inside QEMU.

```sh
git clone https://github.com/OrgGem/mini-pod.git
cd mini-pod
cargo build --release --locked --bins
pwsh -File scripts/build-portable-bundles.ps1
```

The builder creates development keys and signed bundles under `.cache/`.
Keep the signing key private. Host and guest-binary release archives alone
do not supply a complete bootable signed bundle. For prebuilt binaries and
platform prerequisites, see [installation](docs/guide.md#1-system-requirements--installation).

On Windows, start the daemon in a terminal:

```powershell
.\target\release\sandboxd.exe serve `
  --bundle-dir .cache\bundles-src\x86_64 `
  --pub-key-file .cache\keys\dev-bundle.pub `
  --state-dir "$env:LOCALAPPDATA\minipod\state" `
  --max-sandboxes 4 --max-rss-mb 4096 --max-storage-mb 8192
```

On Linux/macOS, use `./target/release/sandboxd`, the matching bundle
architecture and a private state directory. The [daemon guide](docs/guide.md#3-running-the-daemon-sandboxd-serve)
includes the Bash equivalent and all configuration options.

In another terminal, add `target/release` to `PATH` or invoke its binaries
by their full paths:

```sh
sandbox-cli doctor --smoke
sandbox-cli run --deadline-secs 15 -- /bin/sh -c 'echo hello from the VM'
sandbox-cli --json status
```

`run` performs spawn, execution and cleanup. `AllResourcesCleaned` confirms
teardown; `ProcessExited` still requires resource cleanup. Continue with the
[guide](docs/guide.md) for workspaces, containers, builds, Compose, MCP and SDK.

## Runtime at a glance

This is runtime data flow, not the Cargo dependency graph:

```mermaid
flowchart LR
  Client[CLI / SDK / MCP] --> Local[Owner-only local IPC]
  Local --> Daemon[sandboxd / RuntimeManager]
  Daemon --> VMM[QEMU adapter + signed bundle]
  VMM --> Guest[tiny-init + sandbox-agent]
  Guest --> Exec[Bounded guest execution]
  Guest --> Podman[Podman containers]
  Guest --> Proxy[Host egress proxy]
```

The [architecture document](docs/architecture.md) covers inward dependencies,
injected ports, lifecycle, recovery and security boundaries.

## Performance and experiments

The historical [Phase 6 Windows benchmark](docs/benchmarks/phase6-windows-x86_64.md)
measured **3.5 ms median warm checkout** and **2,092.41 ms median cold spawn**
on its WHPX fixture (`n=3`). These are different operations, not an SLA for
every spawn, container readiness or TCG machine.

The [Xerj BM25 spike](docs/benchmarks/xerj-bm25-tcg-profiling-windows-x86_64.md)
evaluates offline code/log retrieval in a separate TCG VM with pinned Xerj
and `Nehalem-v1`. It is **not integrated** into CLI, SDK or the seven MCP
tools and does not change the product CPU default. Its small synthetic
log fixture does not establish production retrieval quality.

## Development

Use `cargo check --all-targets` during a task. Follow [AGENTS.md](AGENTS.md)
for the full phase gate: workspace tests, live acceptance checks, review,
commit and push. Windows compilation alone does not exercise Linux guest
supervision or prove live KVM/HVF/WHPX behavior. See [development](docs/development.md).

The workspace declares the MIT license in [Cargo.toml](Cargo.toml).
