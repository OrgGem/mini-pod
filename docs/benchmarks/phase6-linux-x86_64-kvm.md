# mini-pod Benchmark Report

- **Platform:** linux-x86_64
- **Arch:** x86_64
- **Accelerator:** kvm
- **Warm Pool Target (p50):** <= 500.0 ms (PASS)

## Metrics Summary

| Metric | Category | Status | n | Min (ms) | p50 (ms) | p95 (ms) | Max (ms) | Mean (ms) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cold_boot_spawn` | Cold Boot | Measured | 3 | 1205.81 | 1254.31 | 1768.19 | 1768.19 | 1409.44 |
| `cold_boot_first_exec` | Cold Boot | Measured | 3 | 25.87 | 27.21 | 30.14 | 30.14 | 27.74 |
| `warm_checkout_spawn` | Warm Checkout | Measured | 3 | 0.49 | 0.57 | 0.79 | 0.79 | 0.62 |
| `warm_checkout_first_exec` | Warm Checkout | Measured | 3 | 16.56 | 25.60 | 26.36 | 26.36 | 22.84 |
| `snapshot_restore` | Snapshot Restore | DeferredPostMvp | - | - | - | - | - | - |
| `container_ready_cold_podman` | Container-Ready | Measured | 3 | 3076.50 | 3078.11 | 3094.76 | 3094.76 | 3083.12 |
| `container_ready_warm_vm` | Container-Ready | Measured | 3 | 74.59 | 74.69 | 85.10 | 85.10 | 78.13 |

## Separated Metric Details

### 1. Cold Boot
- `cold_boot_spawn`: samples (ms) = [1768.19, 1205.81, 1254.31]
- `cold_boot_first_exec`: samples (ms) = [25.87, 27.21, 30.14]

### 2. Warm Checkout
- Target check (`Warm Checkout <= 500.0 ms`): p50 = 0.57 ms -> PASS
- `warm_checkout_spawn`: samples (ms) = [0.79, 0.57, 0.49]
- `warm_checkout_first_exec`: samples (ms) = [25.60, 26.36, 16.56]

### 3. Snapshot Restore
- `snapshot_restore`: **DeferredPostMvp** — State/Memory Snapshot deferred post-MVP per BRD.md Section 4.1 & Section 6

### 4. Container-Ready
- `container_ready_cold_podman`: samples (ms) = [3094.76, 3078.11, 3076.50]
- `container_ready_warm_vm`: samples (ms) = [74.59, 74.69, 85.10]

## Measurement Notes & Scope

- **Suite:** `crates/sandbox-vmm/tests/phase6_warm_pool_and_bench_e2e.rs`
- **Cold Boot (`cold_boot_spawn`, `cold_boot_first_exec`):** `WarmPoolConfig` disabled (`target_size = 0`); VM spec = 1 vCPU, 256 MiB guest RAM, 512 MiB host RSS cap, 256 MiB disk / 512 MiB host storage (`NetworkPolicy::Isolated`, `AccelerationPolicy::Required`). `cold_boot_spawn` times `RuntimeManager::spawn()`; `cold_boot_first_exec` times from `spawn()` return until the first guest `exec_stream` (`/bin/echo ok`) completes.
- **Warm Checkout (`warm_checkout_spawn`, `warm_checkout_first_exec`):** Pool pre-warmed cleanly to `ready_vms = 1` before each sample (`1 vCPU / 256 MiB RAM`). `warm_checkout_spawn` times `RuntimeManager::spawn()` checkout; `warm_checkout_first_exec` times from `spawn()` return until `/bin/echo ok` completes.
- **Snapshot Restore (`snapshot_restore`):** Explicitly marked `DeferredPostMvp` per `BRD.md` Section 4.1 & Section 6.
- **Container-Ready (`container_ready_cold_podman`, `container_ready_warm_vm`):** VM spec = 2 vCPU, 768 MiB guest RAM, 1024 MiB host RSS cap, 512 MiB disk / 1024 MiB host storage, attached to `DockerCompatServer` on loopback HTTP (`bollard`). `container_ready_cold_podman` measures the first container start on a fresh VM (`podman system service` lazy cold boot + `import_image(echo-http.tar)` + `create_container` + `start_container` + `inspect_container` + Host HTTP `GET 127.0.0.1:<port>/hello` returning `200 OK`); `container_ready_warm_vm` measures subsequent `create_container` + `start_container` + `inspect_container` + Host HTTP `GET 127.0.0.1:<port>/hello` `200 OK` iterations on the Podman-warm VM with `echo-http` pre-imported (stopping and removing each prior container cleanly between iterations).
