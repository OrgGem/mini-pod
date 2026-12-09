# mini-pod user and operations guide

Updated **2026-11-30** for the `0.1.3` workspace and current CLI surface.
Run commands from the repository root unless a step says otherwise. Source
builds use `target/release/`; installed binaries can be invoked by name after
adding their directory to `PATH`.

[Overview](../README.md) · [Architecture](architecture.md) ·
[Development and verification](development.md) · [Status and evidence](status.md)

1. [Installation](#1-system-requirements--installation)
2. [Signed runtime bundles](#2-building-signed-portable-runtime-bundles)
3. [Daemon configuration](#3-running-the-daemon-sandboxd-serve)
4. [CLI workflows](#4-cli-usage-guide-sandbox-cli)
5. [Docker and Testcontainers](#5-docker-api--testcontainers-integration)
6. [MCP](#6-mcp-server-usage-sandboxd-mcp)
7. [Rust SDK](#7-rust-sdk-usage-sandbox-client)
8. [Troubleshooting and recovery](#troubleshooting-and-recovery)

## 1. System Requirements & Installation

### 1.1 Prerequisites

1. **Rust Toolchain 1.89+ (declared MSRV; CI uses stable):**
   ```bash
   rustup update stable
   rustc --version   # must be >= 1.89.0
   ```
2. **QEMU (`qemu-system-x86_64` / `qemu-system-aarch64` & `qemu-img`):**
   - **Windows (`x86_64`):**
     ```powershell
     winget install SoftwareFreedomConservancy.QEMU
     ```
     Ensure `C:\Program Files\qemu` is in `PATH` (or `mini-pod` will auto-discover it in `C:\Program Files\qemu` and `%LOCALAPPDATA%\Programs\qemu`). Enable **Windows Hypervisor Platform (`WHPX`)** in Windows Features for hardware acceleration (falls back to `TCG` automatically when `AccelerationPolicy::Preferred` is used).
   - **Linux (`x86_64` / `aarch64`):**
     ```bash
     # Ubuntu / Debian
     sudo apt-get update && sudo apt-get install -y qemu-system-x86 qemu-system-arm qemu-utils
     ```
     Grant your user read/write access to `/dev/kvm` (`sudo usermod -aG kvm $USER`) for `KVM` hardware acceleration.
   - **macOS (`x86_64` / `aarch64`):**
     ```bash
     brew install qemu
     ```
     Uses Apple Hypervisor.framework (`-accel hvf`) with automatic fallback to `TCG`.
3. **Docker (Optional — only required when building guest bundles from source):**
   - Needed to run `scripts/build-portable-bundles.ps1` and `scripts/build-test-oci-images.ps1`.

### 1.2 Prebuilt Release Binaries

[GitHub Release v0.1.3](https://github.com/OrgGem/mini-pod/releases/tag/v0.1.3)
contains host archives for Windows x64, Linux x64/arm64 (glibc), and macOS
x64/arm64, plus separate static-musl guest binaries and SHA-256 files. Choose
the host archive for your platform and verify its checksum before extracting.
The guest-binary archive alone is not a bootable signed runtime bundle: the
kernel, rootfs, initramfs and signed manifest must also be supplied.

As checked on **2026-11-30**, npm `latest` and the GitHub release are both
**0.1.3**. Install with `npm install -g @orggem/mini-pod@0.1.3` to pin this
version. The npm publishing failure was resolved by configuring the six
package trusted publishers and rerunning the original publish job. See
[release status](status.md) and the [npm release procedure](npm-release.md).
QEMU and a signed guest runtime bundle are supplied separately for all
installation methods. Linux npm/host packages require glibc, not Alpine/musl.

### 1.3 Build & Install Binaries from Source

Clone the repository and build the workspace in release mode:

```bash
git clone https://github.com/OrgGem/mini-pod.git
cd mini-pod

# Build daemon (sandboxd), CLI (sandbox-cli), and bundle signer (bundle-pack)
cargo build --release --bins
```

Compiled binaries are placed in `target/release/`:
- `target/release/sandboxd` (`sandboxd.exe` on Windows) — Local control daemon & MCP server
- `target/release/sandbox-cli` (`sandbox-cli.exe` on Windows) — Command-line client
- `target/release/bundle-pack` (`bundle-pack.exe` on Windows) — Ed25519 bundle manifest generator & signer

Or install directly into `~/.cargo/bin`:

```bash
cargo install --path bins/sandboxd
cargo install --path bins/sandbox-cli
```

### 1.4 Quickstart Checklist (After Cloning)

1. **Install QEMU (`qemu-system-*` & `qemu-img`)** and enable hardware acceleration (`WHPX` on Windows, `/dev/kvm` on Linux, `HVF` on macOS).
2. **Build host binaries:** `cargo build --release --bins`
3. **Generate signed Portable Runtime Bundle:** `pwsh -File scripts/build-portable-bundles.ps1` (creates `.cache/keys/dev-bundle.pub` and `.cache/bundles-src/x86_64`).
4. **Start daemon (Terminal 1):**
   ```powershell
   .\target\release\sandboxd.exe serve --bundle-dir .cache\bundles-src\x86_64 --pub-key-file .cache\keys\dev-bundle.pub --state-dir "$env:LOCALAPPDATA\minipod\state" --warm-pool-size 1
   ```
5. **Run a sandbox command or open the interactive TUI (Terminal 2):**
   ```powershell
   .\target\release\sandbox-cli.exe tui
   # Or scriptable CLI commands:
   .\target\release\sandbox-cli.exe --json status
   .\target\release\sandbox-cli.exe --json spawn --rss-mb 512 --ttl-secs 300
   .\target\release\sandbox-cli.exe list
   .\target\release\sandbox-cli.exe exec <SANDBOX_ID> -- /bin/uname -a
   .\target\release\sandbox-cli.exe destroy <SANDBOX_ID>
   ```

---

## 2. Building Signed Portable Runtime Bundles

`mini-pod` boots micro-VMs from an Ed25519-signed **Portable Runtime Bundle** containing:
- `kernel/vmlinuz-virt` — Pinned Alpine `linux-virt` kernel
- `boot/initramfs.cpio.gz` — Reproducible initramfs with `tiny-init` as `/init`
- `rootfs/base.qcow2` — Read-only ext4/QCOW2 rootfs with `sandbox-agent` and `podman`/`crun`
- `bin/tiny-init` & `bin/sandbox-agent` — Static musl guest binaries
- `manifest.v1` & `manifest.sig` — Canonical manifest and 64-byte Ed25519 signature

### 2.1 Build Reproducible Multi-Arch Bundles (`x86_64` & `aarch64`)

```powershell
pwsh -File scripts/build-portable-bundles.ps1
```

By default, this script:
1. Generates a development Ed25519 keypair in `.cache/keys/dev-bundle.key` and `.cache/keys/dev-bundle.pub` (if not already present).
2. Builds `x86_64` and `aarch64` bundles in `.cache/bundles-src/x86_64` and `.cache/bundles-src/aarch64`, with pinned base-image digests and deterministic timestamp/filesystem settings.

The script replaces each architecture's output directory. For an independent
build, pass `-OutDir <new-directory>` and optionally `-KeyDir <key-directory>`;
do not point it at a bundle currently serving a daemon. Reproducibility must
be checked by comparing independent build outputs. Base-image pins alone
do not freeze packages fetched from the Alpine repositories, and this
documentation update does not claim a new two-build reproducibility test.

### 2.2 Custom Keypair & Manual Signing (`bundle-pack`)

To generate your own production Ed25519 keypair and sign a bundle directory:

```bash
# 1. Generate a 32-byte Ed25519 secret key and 32-byte public key (64 hex chars each)
cargo run --release -p sandbox-image --bin bundle-pack -- \
  --generate-keypair ./keys/prod-bundle.key ./keys/prod-bundle.pub

# 2. Pack and sign a bundle directory
cargo run --release -p sandbox-image --bin bundle-pack -- \
  --bundle-dir .cache/bundles-src/x86_64 \
  --bundle-id minipod-linux-x86_64-v1 \
  --host-os any \
  --guest-arch x86_64 \
  --pin "rust_alpine_digest=sha256:2cccd8b212b37dad15a555589c1b6787da4ab913fe24d8a9b2d99d3498869409" \
  --pin "alpine_digest=sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc" \
  --pin "source_date_epoch=1704067200" \
  --entry "kernel=kernel/vmlinuz-virt" \
  --entry "initrd=boot/initramfs.cpio.gz" \
  --entry "base_rootfs_qcow2=rootfs/base.qcow2" \
  --entry "tiny_init=bin/tiny-init" \
  --entry "guest_agent=bin/sandbox-agent" \
  --secret-key-file ./keys/prod-bundle.key
```

---

## 3. Running the Daemon (`sandboxd serve`)

`sandboxd serve` runs the local control daemon over an **owner-only** OS IPC endpoint:
- **Windows default endpoint:** `\\.\pipe\minipod-sandboxd-<USERNAME>` (Win32 DACL `D:P(A;;GA;;;{USER_SID})` + `PIPE_REJECT_REMOTE_CLIENTS`)
- **Linux / macOS default endpoint:** `unix://$XDG_RUNTIME_DIR/minipod/ctl.sock` or `unix:///tmp/minipod-<UID>/ctl.sock` (`0600` socket inside a `0700` owner-only directory)

### 3.1 Start `sandboxd serve` on Windows (PowerShell)

```powershell
.\target\release\sandboxd.exe serve `
  --bundle-dir .cache\bundles-src\x86_64 `
  --pub-key-file .cache\keys\dev-bundle.pub `
  --state-dir "$env:LOCALAPPDATA\minipod\state" `
  --warm-pool-size 1 `
  --max-sandboxes 8 `
  --max-rss-mb 4096 `
  --max-storage-mb 8192 `
  --admission-timeout-ms 5000
```

### 3.2 Start `sandboxd serve` on Linux / macOS (Bash)

```bash
./target/release/sandboxd serve \
  --bundle-dir .cache/bundles-src/x86_64 \
  --pub-key-file .cache/keys/dev-bundle.pub \
  --state-dir "$HOME/.local/state/minipod" \
  --warm-pool-size 1 \
  --max-sandboxes 8 \
  --max-rss-mb 4096 \
  --max-storage-mb 8192 \
  --admission-timeout-ms 5000
```

### 3.3 `sandboxd` Options & Environment Variables

| Option | Environment Variable | Description |
| --- | --- | --- |
| `--bundle-dir <PATH>` | `MINIPOD_BUNDLE_DIR` | Path to the signed Portable Runtime Bundle directory (required). |
| `--pub-key-file <PATH>` | `MINIPOD_PUB_KEY_FILE` | File containing the 64-character hex Ed25519 public key. |
| `--pub-key-hex <HEX>` | `MINIPOD_PUB_KEY_HEX` | Inline 64-character hex Ed25519 public key. |
| `--state-dir <PATH>` | `MINIPOD_STATE_DIR` | Durable state directory for `state.lock`, crash journals (`journals/`), and per-VM overlays (`sandboxes/`). |
| `--endpoint <URI>` | `MINIPOD_ENDPOINT` | Custom local control endpoint (`\\.\pipe\...` / `npipe://...` on Windows, `unix:///...` on Unix). Plain TCP (`tcp://`, `http://`) is rejected. |
| `--ready-file <PATH>` | — | Writes an atomic JSON readiness file (`{"endpoint":"...","pid":...}`) once the listener is bound. |
| `--qemu-bin <PATH>` | `MINIPOD_QEMU_BIN` | Explicit path to `qemu-system-x86_64` or `qemu-system-aarch64`. |
| `--qemu-img-bin <PATH>` | `MINIPOD_QEMU_IMG_BIN` | Explicit path to `qemu-img`. |
| `--arch <x86_64\|aarch64>` | `MINIPOD_ARCH` | Guest architecture (defaults to host native architecture). |
| `--warm-pool-size <N>` | — | Number of pre-booted `Isolated` VMs (`1 vCPU`, `256 MiB` RAM, `512 MiB` RSS cap, `512 MiB` disk); default `0`. Sub-500 ms checkout is a measurement target, not an SLA. |
| `--max-sandboxes <N>` | — | Maximum concurrent active + warm sandboxes. |
| `--max-rss-mb <N>` | — | Maximum total Host RSS budget across all sandboxes in MiB. |
| `--max-storage-mb <N>` | — | Maximum total Host physical storage budget in MiB. |
| `--admission-timeout-ms <MS>` | — | Time in milliseconds a foreground `spawn` waits in the FIFO admission queue before returning `AdmissionRejected` (default: `0`). |

---

## 4. CLI Usage Guide (`sandbox-cli`)

`sandbox-cli` connects to `sandboxd` over the default owner-only endpoint (or `--endpoint <URI>` / `MINIPOD_ENDPOINT`). Use the global `--json` option before the subcommand for structured output; the interactive TUI remains a terminal interface.

### Run a one-shot workload

```bash
sandbox-cli run --input ./job /tmp/work --cwd /tmp/work --output /tmp/work/out ./result --deadline-secs 60 -- sh ./process.sh
```

`run` creates a VM with isolated networking by default, copies the explicitly selected input into it, executes the command, copies the selected output after a successful execution, and attempts to destroy the sandbox. The command and its tools must be available in the guest bundle, and the copy-in destination must be writable in the guest. Omit either transfer flag when it is not needed. The output destination must not exist and its parent directory must already exist. Output is extracted into a private staging directory on the same filesystem and published with an atomic no-overwrite rename.

`run` accepts the resource, isolation, accelerator, network, and TTL options of `spawn`, as well as the working directory, user, environment, deadline, and output budget options of `exec`. `--operation-id` is available on `spawn` and is not accepted by `run`. `run` renews the lease during the operation. An interrupt requests cancellation and cleanup. With `--json`, the result contains separate `workload`, `copy_out`, and `cleanup` objects and the sandbox ID when known. Cleanup that reports `ProcessExited` or an unknown outcome makes the command fail and includes the sandbox ID when available for investigation.

The Linux guest agent gives each guest exec its own cgroup v2 leaf with a limit of 128 tasks, including threads. The kernel rejects new tasks at capacity. The agent stays outside the leaf and can accept the next exec on the same VM. A failure to install the limit rejects the guest exec before launch. Commands targeting an existing Podman container use that container's resource policy.

### 4.1 Check Daemon Status & List Active Sandboxes

```bash
sandbox-cli status
sandbox-cli --json status

# Check the daemon's configured QEMU, qemu-img, bundle, and accelerator candidates
sandbox-cli doctor
sandbox-cli --json doctor
# Start an isolated VM, verify guest execution, report its actual accelerator, and clean up
sandbox-cli doctor --smoke
sandbox-cli --json doctor --smoke --accel required

sandbox-cli list
sandbox-cli --json list
```

`doctor` checks the daemon connection and reports whether its configured QEMU and `qemu-img` run, whether the configured bundle verifies against the key loaded by the daemon, and which accelerator candidates its host and guest architecture support. Accelerator candidates come from a QEMU probe and do not establish that a VM can boot. Checks that cannot be made are reported as `unknown`, and the command exits nonzero when any check fails or is unknown.

`doctor --smoke` additionally requests an isolated sandbox, runs `/bin/sh -c 'exit 0'` in the guest, and reports the accelerator selected by the active VM driver and the cleanup result. It may check out a VM from the warm pool, so a passing smoke check does not measure cold boot. `--accel required` requires hardware acceleration; the default is `preferred`, which permits QEMU TCG when hardware acceleration is unavailable.

### 4.1b Interactive Container Sandbox Console (`sandbox-cli tui`)

Launch the full-screen keyboard-driven terminal dashboard for live sandbox VM and guest Podman container administration:

```bash
sandbox-cli tui
sandbox-cli tui --refresh-ms 500
```

| Key | Scope | Action |
| --- | --- | --- |
| `Tab` / `Shift+Tab` / `1-3` | Global | Switch focus between **Sandboxes**, **Guest Containers**, and **Output & Activity Log** |
| `s` | Sandboxes | Spawn a sandbox (`[1]` Warm-Pool Isolated, `[2]` Container Isolated, `[3]` Container + Internet) |
| `r` | Sandboxes | Renew selected sandbox lease (`+300s`) |
| `d` | Sandboxes | Bind & display owner-only `DOCKER_HOST` endpoint (`Standard` or `Testcontainers` mode) |
| `e` | Sandboxes | Execute a shell command inside the selected Guest VM |
| `D` / `Del` | Sandboxes | Destroy selected sandbox (with `y/n` confirmation) |
| `c` / `Enter` | Containers | Inspect/refresh `podman ps -a` inside the selected sandbox |
| `b` | Containers | Build an OCI image from a host directory + `Dockerfile` (`<context_dir> <image:tag>`) |
| `C` (`Shift+c`) | Containers | Deploy a multi-container `compose.yaml` / `docker-compose.yml` stack into the sandbox |
| `i` | Containers | Stream a host OCI `.tar` archive (`docker save` / `podman save`) into air-gapped guest `podman load` |
| `n` | Containers | Run a new detached container (`podman run -d ...`) |
| `x` | Containers | Execute a command directly inside the selected container (`ExecTarget::Container`) |
| `l` | Containers | Tail container logs (`podman logs --tail 100`) into Output pane |
| `S` | Containers | Start or Stop the selected container |
| `X` / `Del` | Containers | Force-remove the selected container (with `y/n` confirmation) |
| `R` / `?` / `q` | Global | Force refresh / Toggle keyboard help / Quit cleanly |

### 4.1c Desktop Console (`sandbox-desktop`, optional)

`bins/sandbox-desktop` is a GPUI ([gpui-kit](https://github.com/longbridge/gpui-kit), pinned by git rev) window over the same owner-only control endpoint. It lists sandboxes (TTL, live/budget RSS, network, Docker endpoint), spawns the three TUI presets, renews (`+300s`), destroys after confirmation, streams `/bin/sh -c` commands in the guest or a container with cancel, and lists/starts/stops/removes guest Podman containers.

Starting with v0.1.5, GitHub host release archives include `sandbox-desktop`
(`sandbox-desktop.exe` on Windows). Extract the matching host archive and run
the binary from that directory. The npm distribution provides the CLI and daemon.

It is excluded from the root workspace because gpui-kit needs Rust 1.100+; it has its own `Cargo.lock`. Windows builds need the MSVC toolchain plus Visual Studio Build Tools (C++ workload) and a Windows 10/11 SDK (`fxc.exe`); Linux needs the X11/Wayland/fontconfig development packages GPUI uses.

```powershell
cd bins\sandbox-desktop
cargo +stable-x86_64-pc-windows-msvc run --release -- --endpoint \\.\pipe\minipod-sandboxd-<user>
```

Without `--endpoint` it uses `MINIPOD_ENDPOINT` or the same per-user default as `sandbox-cli`.

The header has **Connect** (reconnect now), **Start sandboxd**, **Stop sandboxd** (asks first; sends the control `Shutdown`) and **Settings**. Settings are saved to `%APPDATA%\minipod\desktop.json` (`$XDG_CONFIG_HOME/minipod/desktop.json`, default `~/.config`): the daemon endpoint plus the absolute paths **Start sandboxd** passes to `sandboxd serve` (executable, `--bundle-dir`, `--pub-key-file`, optional `--state-dir`, `--qemu-bin`, `--qemu-img-bin`) and `--warm-pool-size`. The started daemon writes to `sandboxd.log` next to that file and keeps running after the window closes. Endpoint precedence: `--endpoint`, then the saved endpoint, then `MINIPOD_ENDPOINT`, then the per-user default.

**Spawn warm** spawns the warm-pool preset; its menu (▾) lists all three presets. The command box grows to three lines; **Ctrl+Enter** runs it in the guest through `/bin/sh -c`.

### 4.2 Spawn a Micro-VM Sandbox

Choose resource budgets according to the host's reported enforcement.
vCPU count is not a host CPU quota, and guest RAM is not a host RSS limit.
Windows can apply Job Object limits; Linux needs delegated cgroup v2 for
hard host CPU/RSS limits; macOS reports these configured hard limits as
unsupported. Host storage accounting is `BestEffort`. Inspect the returned
capabilities rather than assuming every requested budget is a hard limit.

`--network unrestricted` is also accepted explicitly: it uses the host
proxy without the public-IP/domain restrictions and reports egress filtering
as `Unsupported`. It can reach private/host destinations. Keep `isolated`
or a filtered policy when those destinations must be excluded.

- **Warm Pool Checkout (matches default warm template: `isolated`, `1` vCPU, `256 MiB` RAM, `512 MiB` RSS, `512 MiB` disk):**
  ```bash
  sandbox-cli --json spawn --rss-mb 512 --ttl-secs 300
  ```
- **Retryable spawn request:** `sandbox-cli --json spawn --operation-id <lowercase-UUID> --rss-mb 512`. Retry the same logical request with the same UUID and identical spec. If the operation has expired or belongs to a previous daemon incarnation, use a new UUID for a fresh spawn after checking the daemon state.
- **Custom Network Policy (`isolated`, `internet`, or repeatable `allow:<domain>:<port>`):**
  ```bash
  # Allow outbound HTTPS/HTTP only to github.com:443 and *.npmjs.org:443 via HostEgressProxy
  sandbox-cli spawn \
    --isolation vm \
    --accel preferred \
    --network allow:github.com:443 \
    --network "allow:*.npmjs.org:443" \
    --vcpus 2 \
    --ram-mb 512 \
    --rss-mb 768 \
    --cpu-millicores 1000 \
    --disk-mb 1024 \
    --storage-mb 2048 \
    --ttl-secs 600
  ```

### 4.3 Copy Workspace In, Execute Commands, and Copy Results Out

```bash
# 1. Copy a host directory or file into the guest VM (safe tar: rejects symlinks, '..', reparse points)
sandbox-cli copy-in <SANDBOX_ID> ./my-project /workspace/app

# 2. Run a command inside the Guest VM with environment variables, working directory, and budgets
sandbox-cli exec <SANDBOX_ID> \
  --cwd /workspace/app \
  --user 0:0 \
  --env RUST_BACKTRACE=1 \
  --deadline-secs 60 \
  --stdout-budget-bytes 1048576 \
  --stderr-budget-bytes 262144 \
  -- /bin/sh -c "uname -a && ls -la /workspace/app"

# 3. Run a command directly inside a running Podman container within the Guest VM
sandbox-cli exec <SANDBOX_ID> \
  --container my-container \
  --cwd /work \
  -- /bin/sh -c "env && ps aux"

# 4. Copy build artifacts from the guest VM back to the host (staged atomically via temp files)
sandbox-cli copy-out <SANDBOX_ID> /workspace/app/dist ./host-dist
```

### 4.4 Renew Lease & Destroy Sandbox (Idempotent)

```bash
# Extend lease TTL by 600 seconds from now
sandbox-cli renew <SANDBOX_ID> --ttl-secs 600

# Destroy sandbox and reclaim all host processes, overlays, and journals (idempotent)
sandbox-cli destroy <SANDBOX_ID>
```

### 4.5 Build Local Images (`Dockerfile`) & Run `compose.yaml` Stacks (No Host Docker Required)

`sandbox-cli` includes native `build` and `compose` subcommands that work on clean hosts **without Docker Desktop, `docker.exe`, or `docker-compose` installed**:

```bash
# 1. Build an OCI image inside the sandbox from a local folder + Dockerfile (up to 128 MiB context)
#    Optional `-o` exports the built image back to a host `.tar` archive.
sandbox-cli build <SANDBOX_ID> ./my-app -t my-app:v1 -f Dockerfile --build-arg ENV=prod -o ./my-app.tar

# 2. Bring up a multi-service Compose stack (builds `build:` services, orders `depends_on:`,
#    creates Podman DNS networks & named `volumes:`, and forwards `ports:` to Host 127.0.0.1)
sandbox-cli compose <SANDBOX_ID> up -f ./compose.yaml -p my-app --build

# 3. Check stack status, view service logs, and tear down (including named volumes with `-v`)
sandbox-cli compose <SANDBOX_ID> ps -f ./compose.yaml -p my-app
sandbox-cli compose <SANDBOX_ID> logs -f ./compose.yaml -p my-app --tail 100
sandbox-cli compose <SANDBOX_ID> down -f ./compose.yaml -p my-app -v
```

Use the same project name and file when inspecting or retrying teardown, especially when sharing a sandbox across projects. `up` checks the existing container's Compose project and service labels before replacement. A name collision with another project or service fails with `PolicyViolation`. `down` acts on resources labeled for the selected project, attempts independent cleanup even after errors, and reports listing and deletion failures. A failed `up` or `down` can leave resources behind. Inspect with `compose ps` and retry cleanup as needed. `-v` also removes project-labeled named volumes.

---

## 5. Docker API & Testcontainers Integration

Each sandbox VM runs an isolated Podman daemon inside the guest reachable exclusively over `virtio-serial`. `sandbox-docker-compat` exposes an owner-only Docker Engine HTTP/1.1 endpoint on the Host:

```bash
# Standard mode (blocks all host bind mounts including /var/run/docker.sock)
sandbox-cli docker-endpoint <SANDBOX_ID>

# Testcontainers mode (rewrites the /var/run/docker.sock bind mount to /run/podman/podman.sock inside guest,
# only for the testcontainers/ryuk image; every other image is still denied the socket)
sandbox-cli docker-endpoint <SANDBOX_ID> --allow-reaper-socket
```

The returned URI identifies the sandbox's endpoint and uses an owner-only Windows Named Pipe or a `0600` Unix socket inside a `0700` directory. Capture the returned value instead of constructing the endpoint name. After destroying or replacing a sandbox, obtain a fresh endpoint for the new sandbox.

### Using with `DOCKER_HOST`, `bollard`, or `testcontainers`

```powershell
# PowerShell (Windows)
$env:DOCKER_HOST = (sandbox-cli docker-endpoint <SANDBOX_ID> --allow-reaper-socket).Trim()
$env:TESTCONTAINERS_HOST_OVERRIDE = "127.0.0.1"
```

```bash
# Bash (Linux / macOS)
export DOCKER_HOST="$(sandbox-cli docker-endpoint <SANDBOX_ID> --allow-reaper-socket)"
export TESTCONTAINERS_HOST_OVERRIDE="127.0.0.1"
```

Security policies enforced automatically by `sandbox-docker-compat`:
- Publishes container ports exclusively onto Host `127.0.0.1:<ephemeral_port>` and rewrites `/containers/{id}/json` (`inspect`) and `/containers/json` (`list`) so Testcontainers and Docker SDKs connect seamlessly.
- Supports `101 UPGRADED` HTTP hijack with independent `stdin`/`stdout` half-close (`/exec/{id}/start`, `/containers/{id}/attach`).
- Blocks `/libpod/*` routes (`403 Forbidden`), canonicalizes URL paths, rejects duplicate or case-smuggled JSON keys, and blocks raw host bind mounts, `Privileged=true`, `CapAdd`, `Devices`, `DeviceCgroupRules`, and host namespace sharing (`400 Bad Request`).

---

## 6. MCP Server Usage (`sandboxd mcp`)

`sandboxd mcp` implements a newline-delimited JSON-RPC 2.0 Model Context Protocol (`2024-11-05`) server over `stdio`. It supports two modes:

### 6.1 Connected Mode (Shares a Running `sandboxd serve` Daemon)

```json
{
  "mcpServers": {
    "mini-pod": {
      "command": "sandboxd",
      "args": [
        "mcp",
        "--connect",
        "\\\\.\\pipe\\minipod-sandboxd-YourUser"
      ]
    }
  }
}
```

### 6.2 Standalone Mode (Manages its Own Embedded Runtime)

```json
{
  "mcpServers": {
    "mini-pod": {
      "command": "sandboxd",
      "args": [
        "mcp",
        "--bundle-dir",
        "D:\\Git\\mini-pod\\.cache\\bundles-src\\x86_64",
        "--pub-key-file",
        "D:\\Git\\mini-pod\\.cache\\keys\\dev-bundle.pub",
        "--state-dir",
        "C:\\Users\\YourUser\\AppData\\Local\\minipod\\mcp-state",
        "--warm-pool-size",
        "1"
      ]
    }
  }
}
```

### Exposed MCP Tools

| Tool Name | Description |
| --- | --- |
| `sandbox_status` | Query active sandboxes, warm pool readiness, and host resource reservations. |
| `sandbox_spawn` | Spawn an isolated or egress-filtered micro-VM with custom CPU/RAM/disk/TTL budgets. |
| `sandbox_exec` | Execute a command inside the guest VM or a container (`argv`, `cwd`, `env`, `deadline_secs`). |
| `sandbox_renew_lease` | Renew a sandbox's TTL lease (`sandbox_id`, `ttl_secs`). |
| `sandbox_copy_in` | Safely pack and copy a host file/directory into the guest (`src_host`, `dst_guest`). |
| `sandbox_copy_out` | Safely copy and extract a guest file/directory to the host (`src_guest`, `dst_host`). |
| `sandbox_destroy` | Idempotently destroy a sandbox and verify `AllResourcesCleaned`. |

### 6.3 Bundled Agent Skill (`skills/sandbox-cli`)

For CLI-driven coding agents (Antigravity, Claude Code, Cursor, Codex), a minimal progressive-disclosure skill is provided at [`skills/sandbox-cli/SKILL.md`](../skills/sandbox-cli/SKILL.md) (with container/daemon details in [`skills/sandbox-cli/references/containers-and-daemon.md`](../skills/sandbox-cli/references/containers-and-daemon.md)).

- **Antigravity (`skills.json`):** Add `{ "entries": [{ "path": "skills" }] }` to `.agents/skills.json`.
- **Standalone / `npx skills`:** Copy `skills/sandbox-cli` into `.agents/skills/sandbox-cli` (or run `npx skills add OrgGem/mini-pod`).

---

## 7. Rust SDK Usage (`sandbox-client`)

Add `sandbox-client` and `sandbox-core` as workspace/path dependencies, or pin this repository to a reviewed commit, to control `sandboxd` without pulling in daemon, VMM, or MCP dependencies. This guide does not claim these crates are published on crates.io. The example also needs Tokio's macros and runtime features.

The example shows the successful path. A real caller must attempt `destroy`
after intermediate errors as well; dropping a client is not sandbox teardown.
Use `sandbox-cli run` for a managed one-shot workflow, or implement explicit
finally-style cleanup and check `DestroyStatus` in an SDK application.

```rust
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use sandbox_client::{ControlEndpoint, SandboxClient};
use sandbox_core::{
    AccelerationPolicy, DestroyStatus, ExecRequest, ExecTarget, IsolationMode, NetworkPolicy,
    ResourceBudget, SandboxSpec,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Set MINIPOD_ENDPOINT to the running daemon's local pipe or socket URI.
    let endpoint = ControlEndpoint::parse(&std::env::var("MINIPOD_ENDPOINT")?)?;
    let client = SandboxClient::new(endpoint);

    // 1. Spawn a micro-VM (matches Warm Pool template when warm-pool-size > 0)
    let lease = client
        .spawn(SandboxSpec {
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
        })
        .await?;

    // 2. Copy host files in, execute a command, and copy results out
    client
        .copy_in_path(&lease.id, Path::new("./src"), "/tmp/work_in")
        .await?;

    let out = client
        .exec_collect(
            &lease.id,
            ExecRequest {
                target: ExecTarget::Guest,
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "mkdir -p /tmp/work_out && ls -la /tmp/work_in > /tmp/work_out/listing.txt && cat /tmp/work_out/listing.txt".into(),
                ],
                env: BTreeMap::new(),
                cwd: None,
                user: None,
                deadline: Duration::from_secs(15),
                stdout_budget_bytes: 256 * 1024,
                stderr_budget_bytes: 64 * 1024,
            },
        )
        .await?;
    assert_eq!(out.exit.code, Some(0));
    print!("{}", String::from_utf8_lossy(&out.stdout));

    client
        .copy_out_to_path(&lease.id, "/tmp/work_out", Path::new("./out"))
        .await?;

    // 3. Optionally enable the owner-only Docker API endpoint for bollard / testcontainers
    let docker_uri = client.enable_docker_compat(&lease.id, false).await?;
    println!("Docker endpoint: {docker_uri}");

    // 4. Idempotent teardown
    let status = client.destroy(&lease.id).await?;
    assert_eq!(status, DestroyStatus::AllResourcesCleaned);
    Ok(())
}
```

For streaming execution, consume output with `next_output()` or use `collect()` / `exec_collect()` when output is needed. `ClientExecStream::wait_exit()` discards unread output while waiting to avoid blocking on a full output queue. Its result can be awaited again after a caller cancels a pending wait.

---


## Troubleshooting and recovery

| Symptom | Check and action |
| --- | --- |
| Cannot connect to daemon | Check `--endpoint` / `MINIPOD_ENDPOINT`, readiness file and owner account. Start `sandboxd serve` before connected CLI/MCP. A TCP URL is not a supported control endpoint. |
| QEMU or qemu-img not found/blocked | Run `doctor`; set the explicit binary paths when needed. Treat OS security-policy denial as an error to resolve with the administrator, not permission to bypass it. |
| Bundle verification or architecture failure | Supply the complete matching bundle and its trusted public key. Verify manifest/signature/component hashes; do not disable verification. Host archives and guest-binary archives alone are insufficient. |
| Hardware acceleration unavailable | Use `doctor --smoke` and inspect the actual accelerator. `Preferred` may use TCG; `Required` must fail. TCG can be substantially slower and still uses a VM. |
| `AdmissionRejected` | Inspect active/warm reservations and configured RSS/storage/count caps. Destroy unused sandboxes or choose appropriate limits; optionally configure a bounded admission timeout. |
| Warm checkout takes a cold path | Check pool readiness and exact template compatibility. Pool size is not a promise that every request matches an available VM. |
| Exec cannot create another process/thread | Current Linux guest source caps each guest exec at 128 tasks including threads. Reduce workload parallelism; do not silently remove the cap. Check the actual embedded agent when using an old bundle. |
| Copy fails | Check SDK/runtime size and entry caps, writable guest destination and forbidden paths/links. Copy-out destination must not exist and its parent must exist. |
| Image pull/build fails offline | Isolated is the default. Import the required offline OCI fixture or explicitly select an allowed egress policy. Build/Compose support is a subset, not complete Docker parity. |
| State directory is locked | Another daemon owns it. Stop that owner cleanly or use a separate private state directory. Do not delete its live lock/journals/overlays. |
| Destroy returns `ProcessExited` | Process exit is incomplete cleanup. Preserve the sandbox ID/state, retry destroy and inspect logs. Startup reconciliation retries interrupted cleanup; verify `AllResourcesCleaned`. |
| Search tool is missing | Expected: Xerj remains a standalone spike. It is not installed or exposed by the seven MCP tools. |

For crash recovery, restart the daemon with the **same private state
directory**, bundle and intended configuration so reconciliation can inspect
the journals. Check `sandbox-cli --json status` and `list`, and retain logs
when cleanup is incomplete. Do not manually reuse a suspect overlay as a
fresh sandbox.

For a bug report, include source/binary version, OS, architecture, QEMU
version, actual accelerator, bundle manifest hash, command, sanitized
diagnostics and cleanup result. Do not attach private keys, credentials,
or a copied workspace containing secrets. The [development guide](development.md)
explains which tests establish which guarantees.
