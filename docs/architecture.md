# mini-pod architecture

Updated **2026-11-29** against the `0.1.2` workspace and subsequent source
changes. This describes implementation; [BRD v2.1](../BRD.md) remains the
contract for core types, isolation and acceptance gates. [Status](status.md)
separates source behavior from platform measurements.

[Overview](../README.md) · [Operations guide](guide.md) · [Development](development.md)

## System boundary

The host daemon owns sandbox identity, admission, TTL, crash recovery,
resource accounting and policy. Each sandbox uses a QEMU Linux guest with
an immutable base image and a writable per-VM disk overlay. `tiny-init`
boots the guest; `sandbox-agent` handles execution, copies and Podman relay.
User workloads execute inside that VM boundary.

The current adapter implements `VmRequired`. Hardware acceleration changes
how the VM executes, not its isolation mode. A failed hardware probe may
select TCG under `Preferred`; it never silently selects a host container.
`SharedKernelAllowed` is a contract type, not an available host backend.

## Cargo layers and dependencies

Arrows are direct **normal internal Cargo dependencies**, checked with
`cargo metadata --no-deps`. Test-only and third-party dependencies are
omitted. Runtime calls can travel outwards through injected inner ports.

```mermaid
flowchart TB
  daemon[sandboxd] --> client[sandbox-client]
  daemon --> docker[sandbox-docker-compat]
  daemon --> image[sandbox-image]
  daemon --> vmm[sandbox-vmm]
  daemon --> runtime[sandbox-runtime]
  daemon --> core[sandbox-core]
  daemon --> protocol[sandbox-protocol]
  cli[sandbox-cli] --> client
  cli --> vmm
  cli --> core
  client --> core
  docker --> runtime
  docker --> core
  docker --> protocol
  image --> runtime
  image --> core
  vmm --> runtime
  vmm --> core
  vmm --> protocol
  runtime --> core
  runtime --> protocol
  agent[sandbox-agent] --> protocol
  init[tiny-init: no internal crate dependency]
```

| Component | Responsibility and boundary |
| --- | --- |
| `sandbox-core` | Domain types, errors, budgets, enforcement and shared safe-copy validation; no Tokio runtime, HTTP or QEMU dependency; filesystem validation uses `std` |
| `sandbox-protocol` | Framing, negotiation, streams, control priority and credit backpressure; no host VM policy |
| `sandbox-runtime` | `RuntimeManager`, lifecycle, admission, leases, journals, warm pool, copies and egress policy; defines ports instead of constructing adapters |
| `sandbox-vmm` | QEMU launch, accelerator/IPC probing, process containment and guest sessions; no lease/admission policy |
| `sandbox-image` | Manifest/signature/hash validation and disk overlays; no guest execution policy |
| `sandbox-docker-compat` | Docker HTTP translation, tunnels, hijacked streams and compatibility limits; delegates lifecycle/policy |
| `sandbox-client` | Local control SDK, streaming execution and safe host copy helpers; depends on core, not daemon/runtime/VMM/MCP |
| `sandboxd` | Configuration, adapter assembly, local listener, Docker endpoints and MCP; primary composition root |
| `sandbox-cli` | CLI/TUI, one-shot workflows, build/Compose subset and diagnostics; also uses VMM diagnostics |
| `tiny-init` | PID 1, guest mounts/overlay setup, modules, reaping and shutdown |
| `sandbox-agent` | Guest RPC, execution supervisor, transfer and Podman relay; depends on protocol |

### Ports and composition

[`ports.rs`](../crates/sandbox-runtime/src/ports.rs) defines `DiskOverlayPort`,
`VmRuntimePort`, `VmSessionPort` and `SandboxTunnelPort`. `BundleOverlayStore`
supplies disk operations and `QemuVmDriver` supplies VM/session operations.

[`build_runtime_with_doctor`](../bins/sandboxd/src/server.rs) loads explicit
configuration, verifies the bundle/architecture, discovers QEMU tools,
constructs the confined process runner and adapters, injects them into
`LocalRuntimeManager`, and starts reconciliation/lease/pool maintenance.
Inner runtime code does not read global environment variables to choose
adapters. Standalone MCP uses this composition; connected MCP uses the SDK
to reach an existing daemon.

## Lifecycle and durable state

`RuntimeManager` exposes `spawn`, `renew_lease`, `exec_stream`, `copy_in`,
`copy_out` and idempotent `destroy`. BRD governs their types/signatures.

```mermaid
sequenceDiagram
  participant C as Client
  participant R as RuntimeManager
  participant J as Durable journal
  participant D as Disk adapter
  participant V as VM adapter
  participant G as Guest agent
  C->>R: spawn(spec)
  R->>R: Validate policy and admit budgets
  R->>J: Record allocation intent
  R->>D: Create overlay
  R->>V: Launch contained QEMU
  V->>J: Persist process identity before boot proceeds
  V->>G: Negotiate protocol and session
  R-->>C: Lease and sandbox identity
  C->>R: exec_stream(request)
  R->>G: Bounded execution over virtio
  G-->>R: Output frames and exit status
  R-->>C: Relay bounded output and exit status
  C->>R: destroy(id)
  R->>J: Record teardown progress
  R->>V: Stop process and session
  R->>D: Remove overlay resources
  R-->>C: AllResourcesCleaned or ProcessExited
```

The private state directory holds exclusive `state.lock`, journals and
sandbox overlays. Journals record process identity with a start token so a
reused PID is not mistaken for the original QEMU. Startup reconciliation
retries interrupted teardown/deletion with backoff. Do not delete live
state or overlays to bypass recovery.

`ProcessExited` proves termination only; `AllResourcesCleaned` also proves
tracked resource cleanup. Leases expire unless renewed. One-shot `run`
renews while working and reports workload, copy-out and cleanup separately.

### Admission and warm pool

Admission accounts for active/warm sandboxes, RSS reservations and storage
budgets. Foreground requests can wait in a bounded FIFO queue until the
configured timeout; exhaustion yields `AdmissionRejected`. Reservations
alone do not imply OS hard enforcement.

The pool holds fresh isolated VMs matching its template. Checkout claims
a ready VM; background replenishment creates another. Used VMs are
destroyed, not returned to the pool. A mismatch or empty pool takes the
normal spawn path. Warm checkout, cold boot and container readiness are
separate measurements; snapshot restore is deferred.

## IPC and execution

There are two distinct local transports:

1. Client-to-daemon: owner-restricted Windows Named Pipe or Unix socket
   (`0600` inside a `0700` directory). Plain host TCP is rejected.
2. Host-to-guest: framed protocol over virtio-serial, backed by QEMU
   `-chardev socket`/AF_UNIX transport, including on Windows. This is not
   the public Named Pipe endpoint. vsock is not the default path.

Frames negotiate versions, carry stream IDs and use credit backpressure
to keep the control lane progressing under output load. The guest
supervisor terminates the execution process group/cgroup on cancellation,
deadline or output-budget exhaustion; closing only a host stream is
insufficient. Current Linux agent source installs an exec cgroup v2 leaf
with **128 tasks including threads**, rejecting launch if the required
limit cannot be installed. Container-targeted exec follows the existing
Podman container's resource policy.

This describes source, not every old bundle. Verify the agent actually
running inside a rootfs when validating task limits. The profiling fixture
qualification is recorded in [status](status.md).

## Trust boundaries

### VM and host processes

On Windows, QEMU/helpers enter a kill-on-close Job Object at creation via
`PROC_THREAD_ATTRIBUTE_JOB_LIST`, with explicit handle inheritance.
Unix drivers manage process/session ownership and available OS controls.
Blocked executables yield diagnostics; do not bypass AppLocker/WDAC/EDR
or downgrade isolation to make a workload run.

### Signed bundles and installed tools

The image layer verifies Ed25519 manifests and component SHA-256 hashes
before bundle use, with atomic publication for validated content. Current
configuration supplies the trusted key through `--pub-key-file` or
`--pub-key-hex`; an embedded production trust root from the BRD target is
not yet the distribution model. A signature authenticates only against
the configured key.

QEMU and `qemu-img` are separately installed/discovered host tools, outside
the guest bundle signature. Host release archives, guest-binary archives
and complete bootable signed bundles are distinct artifacts. Never commit
development signing keys under `.cache/`.

### Network and Docker

Guests use `-nic none`; isolated workloads have no network path. Allowed
egress travels over virtio to the host proxy. For `InternetOnly` and
`DomainAllowList`, the host resolves DNS, checks IPv4/IPv6 destinations,
and connects to the checked IP. Redirects must be checked again. Direct
guest DNS, UDP/QUIC and an alternate NIC must not bypass policy.

Under `InternetOnly`/`DomainAllowList`, the proxy rejects loopback, private,
link-local, ULA, mapped and other special-use addresses. Explicit
`Unrestricted` still uses the proxy but permits these destinations and
reports egress filtering as `Unsupported`; it is not a filtered policy.
Published ports and Docker endpoints are explicit
host-side tunnels. Podman's guest Unix socket is not TCP 2375. Docker
bind mounts are not arbitrary host mounts; copy/context validation applies.

### File transfer

Copy-in/execute/copy-out is the MVP model. Host validation rejects absolute
and traversal paths, symlinks, hardlinks and Windows reparse points.
Copy-out extracts into private staging and publishes by no-overwrite rename.
Guest-supplied archive paths are never trusted host paths.

Limits differ by layer: SDK defaults are 16 MiB/4,096 entries, runtime
copy defaults 64 MiB/16,384 entries, and CLI image build contexts 128 MiB.
An outer limit can reject work before an inner limit is reached. There is
no real-time live mount.

## Resources and platform capabilities

`ResourceBudget` separates guest vCPUs, host CPU quota, guest RAM, host RSS,
virtual disk size and host physical storage. Preserve the contract field
`host_cpu_quota_Millicores`. Guest OOM/ballooning is not host RSS protection;
sparse virtual capacity is not physical disk consumption.

| Resource | Capability boundary |
| --- | --- |
| Windows host CPU/RSS | Job Object limits when configured and supported |
| Linux host CPU/RSS | Delegated cgroup v2 when available; unavailable enforcement must be reported |
| macOS host CPU/RSS | Configured hard quotas unsupported by the current adapter |
| Host storage | Overlay and managed-state accounting; enforcement remains `BestEffort` |
| Guest exec | Deadline, output budgets, process cleanup and Linux task limit |

Use actual `EnforcementLevel` and diagnostics. Architecture support does
not establish live validation on every OS or the latest revision.

## Implemented boundaries and deferred work

- QEMU is implemented; native macOS Virtualization.framework, host rootless
  Podman, Windows ARM64 and live mounts are deferred.
- Host control is local only. mTLS TCP control is not an implemented option.
- Docker HTTP/build/Compose support is a bounded subset; complete
  Docker/BuildKit parity is deferred.
- External snapshots/restore are deferred. Never combine `savevm` on one
  qcow2 image with `loadvm` on a different overlay.
- Seven MCP tools cover lifecycle, execution and copies. Xerj search is
  a standalone experiment, not a registered tool.

An eventual search adapter needs explicit index lifetime, workspace
ownership, query budgets, cancellation, cleanup and result provenance.
The spike does not justify a new core trait, product CPU change, relaxed
guest task limit or production dependency. See the [profiling decision](benchmarks/xerj-bm25-tcg-profiling-windows-x86_64.md).
