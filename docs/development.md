# Development and verification

Updated **2026-11-29**. Read [BRD v2.1](../BRD.md) for contracts and
[AGENTS.md](../AGENTS.md) for mandatory engineering/phase rules.

[Overview](../README.md) · [Architecture](architecture.md) ·
[Operations guide](guide.md) · [Current status](status.md)

## Source map

| Path | Purpose |
| --- | --- |
| `crates/sandbox-core`, `crates/sandbox-protocol` | Domain and wire contracts |
| `crates/sandbox-runtime` | Use cases and adapter ports |
| `crates/sandbox-vmm`, `crates/sandbox-image`, `crates/sandbox-docker-compat` | Infrastructure adapters |
| `crates/sandbox-client` | Embeddable local-control SDK |
| `bins/sandboxd`, `bins/sandbox-cli` | Composition, server/MCP, CLI/TUI |
| `guest/tiny-init`, `guest/sandbox-agent` | Linux guest boot and execution |
| `scripts/build-portable-bundles.ps1` | Guest artifacts and signed development bundles |
| `scripts/build-test-oci-images.ps1` | Offline container fixtures |
| `scripts/benchmarks/xerj` | Standalone pinned search experiment |
| `npm`, `.github/workflows` | npm launchers, CI and release packaging |
| `docs/benchmarks` | Scoped measurements and retained evidence |
| `skills/sandbox-cli` | CLI instructions for coding agents |

## Build prerequisites

The workspace declares Rust edition 2021 and MSRV **1.89**. CI uses stable;
that is not a separate proof of the declared MSRV. Install Rust, platform
linker tools, QEMU with `qemu-img`, PowerShell 7 for build scripts, and
Docker for reproducible Linux guest/OCI builds. Node.js is needed for npm
launcher tests/packaging, not for the Rust daemon.

```sh
cargo build --release --locked --bins
cargo check --all-targets
pwsh -File scripts/build-portable-bundles.ps1
pwsh -File scripts/build-test-oci-images.ps1
```

Use the [guide](guide.md) to configure the signed bundle and matching
architecture. Do not assume a rebuilt standalone `sandbox-agent` replaces
the copy embedded in an already built rootfs. Rebuild/re-sign the bundle
when guest code changes and record manifest/agent hashes in live evidence.

## Task workflow

1. Read the applicable instructions and current phase. In an indexed repo
   (`.codegraph/` exists), use CodeGraph before text searches to locate
   symbols/callers. Fall back to `rg` for unindexed scripts or unavailable
   graph results; do not silently reindex the repository.
2. Make the smallest complete change within its crate boundary. Inspect
   every caller before fixing shared behavior. Avoid speculative traits,
   builders, config options or new dependencies.
3. Add meaningful coverage for nontrivial parsing, I/O, lifecycle or
   security logic. Use `shortcut: <limit>, <upgrade trigger>` for intentional
   known limits. Never shortcut isolation, authentication or cleanup.
4. Run `cargo check --all-targets` during the task. Run targeted harness
   checks appropriate to changed non-Cargo code. Defer the full workspace
   test run to the end-of-phase gate specified in AGENTS.
5. Inspect `git status` and `git diff`; stage only intended source/docs.
   Never commit `.cache/`, `target/`, disk images or private keys. Commit
   with an English Conventional Commit message and push the task branch
   (default prefix `codex/`).

Do not change core signatures/types without updating BRD. New work follows
the seven phases sequentially; a documentation or spike task does not
implicitly reopen or sign off every release gate.

## Verification layers

| Check | What it establishes | What it does not establish |
| --- | --- | --- |
| `cargo check --all-targets` | Current-host source/tests compile | Runtime correctness or foreign-OS behavior |
| `cargo test --workspace` | Host unit/component suite at phase gate | Every opt-in live QEMU fixture |
| Linux guest tests in the CI Alpine builder | Linux-specific supervision/protocol paths | Behavior of an arbitrary cached rootfs |
| npm launcher tests | Platform dispatch, package/error handling | Availability of a published npm version |
| `sandbox-cli doctor` | Configured tools/bundle and candidates | A successful VM boot |
| `sandbox-cli doctor --smoke` | Boot, guest exec, actual accelerator and cleanup for one configuration | Full security, crash, overload or container gates |
| Live acceptance fixtures | Their declared OS/accelerator/bundle/revision | Other platforms or future revisions |

The [CI workflow](../.github/workflows/ci.yml) runs host checks on Ubuntu,
macOS and Windows, plus guest Alpine checks. It includes core without
default features, Clippy, workspace tests and Node tests. It does not force
every live QEMU gate. CI triggers on main pushes and PRs; pushing a feature
branch alone is not evidence that a CI run passed.

For exact test/environment switches, consult the [historical verification
guide](release-candidate-v0.1.0.md) and relevant test source. Opt-in tests
must have their fixture inputs set; a skipped live test is not a pass.

### End-of-phase gate

Follow AGENTS in order: full workspace and phase acceptance tests; fix
failures and repeat; one consolidated Ponytail/Clean Architecture/Kent Beck
review; then sign-off commit/push. The seven release gates also cover:

- Separate cold boot, warm checkout and container-ready measurements;
  snapshot restore remains deferred.
- Admission under overload within host RSS budgets.
- Crash during spawn/destroy without orphan QEMU or leftover disks after recovery.
- Rejection of a second OS user's control connection.
- DNS rebinding/IPv6 and malicious tar rejection.
- Testcontainers lifecycle, mapped ports, logs and cleanup including Ryuk.
- Disk/output exhaustion bounded by deadlines and physical budgets.

Do not replace these checks with a documentation claim or a compile result.

## Benchmarks and search spike

Record source revision, dirty changes, binary/manifest hashes, host OS/CPU,
QEMU version, accelerator/CPU model, guest resources, corpus, query labels,
sampling method and cleanup. Keep concurrent builds/heavy workloads out of
timed VM runs. Distinguish guest process RSS, QEMU host RSS, allocated disk
storage and virtual disk capacity.

The [Xerj harness guide](../scripts/benchmarks/xerj/README.md) documents the
pinned source and offline build/run commands. Profiling modes deliberately
change instrumentation overhead; do not pool their latency with normal
benchmark runs. Whole-result cache hits and `profile: true` cache bypass
are different workloads. Keep exact top-five ID/order/score parity checks
when experimenting with worker count or transport timing.

Curated evidence belongs in `docs/benchmarks`; bulky raw captures remain
under `.cache/` with a SHA-256 manifest. Hashes establish identity, not
future availability of uncommitted raw files. Keep enough compact evidence
in Git to review reported conclusions.

## Releases and documentation maintenance

Follow [npm release procedure](npm-release.md) and the [release workflow](../.github/workflows/release.yml).
Host archives, guest binaries, complete signed bundles and npm packages
are separate deliverables. Check GitHub asset availability and npm dist-tags
independently; one successful publishing job does not prove the other.

When behavior changes, update the guide's commands/options, architecture
boundaries and dated status/evidence together. Preserve old benchmark/RC
reports as history and link forward. Validate local Markdown links/anchors
and examples against CLI help/source. Never relabel an old measurement as
a new-platform or current-head result.
