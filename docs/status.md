# Project status and evidence

Distribution rechecked **2026-11-30**; other evidence checked **2026-11-29**. This is an evidence index, not a new release or
phase sign-off. [BRD v2.1](../BRD.md) remains the contract. The documentation/profiling work did not change production Rust crates or
core APIs. Subsequent IPC/QEMU source changes are listed below.

[Overview](../README.md) · [Guide](guide.md) · [Architecture](architecture.md) ·
[Development](development.md)

## Source, releases and distribution

| Item | Verified state |
| --- | --- |
| Workspace | `0.1.4` (release preparation), edition 2021, declared Rust 1.89 MSRV |
| GitHub release | [v0.1.3](https://github.com/OrgGem/mini-pod/releases/tag/v0.1.3), published 2026-11-29; tag source `2b174769fd9525bf949167e2c4972a8906007af2` |
| GitHub assets | Five host targets: Windows x64, Linux glibc x64/arm64, macOS x64/arm64; two static-musl guest-binary archives and checksums |
| npm | All six packages expose version/latest `0.1.3`; downloaded tarball integrity matches original release artifacts |
| v0.1.3 release workflow | [Attempt 2 succeeded](https://github.com/OrgGem/mini-pod/actions/runs/46235715661/attempts/2); all six npm packages published via trusted publishers with provenance |
| v0.1.2 CI | [Passed host and guest jobs](https://github.com/OrgGem/mini-pod/actions/runs/45556597879) |
| v0.1.2 release workflow | [Overall failed](https://github.com/OrgGem/mini-pod/actions/runs/45556597934): builds and GitHub publication succeeded; [npm publish job failed](https://github.com/OrgGem/mini-pod/actions/runs/45556597934/job/139010870633). Failure cause has not been diagnosed in this task |
| Latest checked main CI | [Passed at 7026cc6](https://github.com/OrgGem/mini-pod/actions/runs/46281192951); not a live-QEMU certificate |
| Post-release source | `8c7be5d` guest module-loading batching and `e359a799` Windows Named Pipe backoff; later commits contain the standalone Xerj spike |

GitHub API release/job records and the npm registry were checked separately.
The [npm package](https://www.npmjs.com/package/@orggem/mini-pod) supplies
host CLI/daemon binaries, not QEMU or a complete signed guest bundle.
Guest-binary archives also need kernel, rootfs, initramfs and a signed
manifest before they form a bootable bundle.

## v0.1.4 release preparation

The next tag includes these production changes since v0.1.3:

- `158f734`: cap Linux tasks per guest exec.
- `6df9b31`: validate the whole archive and host path collisions before extracting.
- `96b9e9c`: hold reservations until VMs are gone; keep reconciling past bad journals.
- `ca6742f`: hold QEMU before exec until its pid is journaled on Unix.
- `e348ff4`, `1171918`: stdin credit pacing so Cancel/EOF always arrive, and
  abandon stalled guest stdin writes so `ExecExit` is always reported.
- `c6bb521`, `99a41bf`: port forwards follow container lifecycle; the reaper
  socket maps only into `testcontainers/ryuk`.
- `8723f40`: sweep staging dirs orphaned by crashed bundle installs.
- `992c0b4`: reject QEMU timeouts large enough to overflow `Instant`.
- `d3d8856`, `b24a32a`: skip redundant root fs grow and bundle re-hashing.

Rust workspace and npm package versions are aligned at 0.1.4. Before tagging,
`cargo test --workspace` passed on Windows, with the live-QEMU phase 2–7 suites
run on a freshly built signed bundle; Linux host tests passed in a local Docker
builder without QEMU, excluding `sandbox-cli` (its link fails there on a
missing musl `renameat2`, an image limitation; CI covers it). Pushing `v0.1.4` triggers the Release Binaries workflow; build completion,
GitHub assets and npm publication must be checked in GitHub Actions.

## v0.1.3 publication and npm recovery

The tag includes the release branch changes, including the standalone
Xerj experiment/documentation and these production changes:

- `0c87665`: refuse to join squatted Named Pipe instances.
- `1b447e3`: verify that the control endpoint is served by the current user.
- `27f8cda`: prefer QEMU from a verified signed bundle when present and warn
  about unsigned tool sources.

Rust workspace and npm package versions are aligned at 0.1.3. The
[release workflow](https://github.com/OrgGem/mini-pod/actions/runs/46235715661)
built all five host targets, both guest targets and six npm artifacts, and
published the GitHub release. The original npm job failed with `E404` on
its first package, `@orggem/mini-pod-win32-x64@0.1.3`. Authenticated inspection
found no trusted publisher connection on any of the six packages. After
all six connections were configured for `OrgGem/mini-pod`, `release.yml`
and direct `npm publish`, rerunning only the failed job succeeded.

Recovery verified the original six artifact ZIP digests and tarball metadata.
After registry propagation, all six npm `latest` tags were `0.1.3` and every
registry tarball matched the original SHA-512 integrity and SHA-1 shasum.
Each registry record includes a provenance attestation. A clean Windows
registry installation passed both command help entrypoints; installed
files match the original main and Windows tarballs. See the
[npm recovery checkpoint](npm-release.md#v013-recovery-checkpoint-2026-11-29).
This did not rebuild v0.1.3 or include subsequent main-branch fixes.

All remote branch heads checked during consolidation were ancestors of
`main` at merge `7026cc6`; its tree matched the release tag and its CI passed.
Old branch references were retained. This is not a new full cross-platform
release gate. Xerj remains a standalone spike, not a product integration.

## Implemented scope

| Area | Current implementation | Qualification |
| --- | --- | --- |
| Isolation | QEMU Linux VMs; KVM/HVF/WHPX candidates and TCG | No working host-rootless fallback; `VmRequired` preserved |
| Lifecycle | Spawn, TTL renewal, bounded exec, copies, idempotent destroy | `ProcessExited` is not `AllResourcesCleaned` |
| Reliability | Process containment, journals, reconciliation, admission, warm pool | Requires host/fixture-specific fault and overload evidence |
| Guest supervision | Deadline/output cancellation, process/cgroup cleanup, current-source 128-task cap | Rebuilt source does not update an old sealed rootfs automatically |
| Networking | No guest NIC; isolated or host-proxied Internet/domain allowlist; explicit unrestricted mode | Unrestricted permits private destinations and reports filtering unsupported; no direct guest UDP/QUIC/DNS bypass |
| Interfaces | Rust SDK, CLI/TUI, one-shot run, seven MCP tools | No search tool registered |
| Containers | Podman relay, Docker API subset, image build and Compose subset | Not full Docker/BuildKit parity |
| Trust | Configured Ed25519 key and component hashes | Embedded production key and bundled trusted QEMU distribution are not complete |
| Accounting | Separate guest/host budgets and reported enforcement | Host storage is `BestEffort`; platform CPU/RSS support differs |

See [architecture](architecture.md) for boundaries and [guide](guide.md)
for actual commands. Scope statements describe source; they do not replace
acceptance tests on a specific OS, accelerator and bundle.

## Verification history and platform scope

The [v0.1.0 verification guide](release-candidate-v0.1.0.md) retains earlier
RC platform/security observations and their limitations. Its November 25
release-failure narrative is historical and superseded for distribution
availability by v0.1.3 above. It is not rewritten as current-head evidence.

Host CI covers Windows, Linux and macOS compilation/component tests; Linux
guest checks exercise guest-specific code. Live fixtures are opt-in, so a
green CI run does not prove every live accelerator/security gate. No new
full Windows/Linux/macOS release gate is claimed by this documentation task.

The historical [Phase 6 WHPX measurement](benchmarks/phase6-windows-x86_64.md)
used three observations per case:

| Metric | Median |
| --- | ---: |
| Cold spawn | 2,092.41 ms |
| Warm checkout | 3.50 ms |
| Cold container-ready | 3,801.77 ms |
| Container-ready from warm VM | 120.90 ms |

These are scoped fixture results, not TCG estimates, current-head reruns,
snapshot restore measurements or universal latency promises.

## Xerj offline search spike

The experiment is separate from product integration. It keeps Xerj commit
`35ccd192508027cccc1b3e69f3b6721cb17cac64`, offline BM25, a frozen mini-pod
corpus and a fixed query set. Later runs use TCG `Nehalem-v1`, 1 vCPU and
1,024 MiB guest RAM; this CPU choice is not a product-default change.

| Stage | Finding and retained evidence |
| --- | --- |
| [Initial spike](benchmarks/xerj-bm25-tcg-windows-x86_64.md) | Baseline feasibility and CPU-instruction crash diagnosis |
| [SIMD/Nehalem](benchmarks/xerj-bm25-tcg-simd-windows-x86_64.md) | SSSE3 alone insufficient for this binary; Nehalem supplies additional required instructions |
| [Log retrieval](benchmarks/xerj-bm25-tcg-log-search-windows-x86_64.md) | Added log-field handling without abandoning code retrieval |
| [Strict logs](benchmarks/xerj-bm25-tcg-strict-log-windows-x86_64.md) | Reject partial-word-set log matches while preserving code OR semantics |
| [Latency](benchmarks/xerj-bm25-tcg-latency-windows-x86_64.md) | Transport changes and rejected quality-changing alternatives |
| [Profiling](benchmarks/xerj-bm25-tcg-profiling-windows-x86_64.md) | Cache/HTTP/scheduling measurements and normal-mode worker-count benchmark |

The fixed quality baseline is Hit@1 **22/28**, Hit@5 **27/28**, MRR **0.875**
on labeled answerable queries. The existing `e08` miss remains. Strict-log
checks require 12/12 positive rank-one matches and 8/8 negatives with no
log hit. Four synthetic log fixtures are too small to establish real-world
quality; exact score/order parity prevents regression only on this corpus.

Profiling results, resource figures, fixture qualification and the current
integration decision are in the linked report. No production search adapter,
new MCP tool, relaxed task limit or Xerj source patch is included.

The six-VM normal benchmark preserved retrieval quality, but two server
workers did not consistently improve latency: median per-VM first p95 was
231.879 ms at default versus 428.842 ms at two workers; warm maxima were
306.132 versus 59.663 ms. The host was not exclusive. Integration remains
deferred, not approved by the smaller warm maximum.

A separate probe of the frozen bundle found an exec cgroup with no
`pids.max`, despite the kernel exposing the pids controller. The running
agent matched the manifest hash; this is not a signature mismatch. These
results do not prove compatibility with the current-source 128-task policy.
Rebuild from identified source and verify that policy before integration;
do not remove the limit.

This update passed `cargo check --all-targets`, six standalone guest-driver
tests and 16 Python harness tests. Ten workload VMs retained exact top-five
ID/order/score parity across 3,072 responses and passed reindex/cleanup; an
eleventh capability-probe VM also cleaned up. Documentation links and CLI
options were checked. No full cross-platform release gate was rerun.

## Remaining acceptance and deferred scope

Before a new production release, revalidate the seven BRD gates against
the actual release binaries and embedded guest agent: latency definitions,
overload, crash cleanup, second-user denial, network/archive attacks,
Testcontainers/Ryuk lifecycle and disk/output exhaustion. Keep platform
and fixture limitations explicit.

Search integration additionally needs held-out real code/log quality,
concurrent/load and tail-latency evidence, compatibility with current guest
task/resource limits, index lifetime/cleanup, incremental freshness and an
explicit interface/ownership design. The spike is not that integration.

Deferred items remain external snapshots, native macOS VM backend, Windows
ARM64, real-time live mounts and full BuildKit parity. Host-rootless and
mTLS TCP control are not implemented options. The `<500 ms` target applies
to warm checkout, not every spawn or search operation.
