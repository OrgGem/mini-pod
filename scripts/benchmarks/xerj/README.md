# Xerj BM25 / mini-pod TCG spike

This is a measurement harness, not a product search adapter. It changes no
runtime contracts. Windows hosts need the normal mini-pod QEMU installation,
Docker, Python 3, Rust, and the signed development bundle/public key used by
the existing runtime tests.

For the latest outcome, start with the [profiling report](../../../docs/benchmarks/xerj-bm25-tcg-profiling-windows-x86_64.md).
It retains the same Xerj pin and validated strict-log query, uses the Nehalem
spike daemon, and separates diagnostic timings from normal benchmarks.
The baseline instructions/results below remain historical controls.

The [2026-11-29 measurement report](../../../docs/benchmarks/xerj-bm25-tcg-windows-x86_64.md)
records three 1 GiB TCG runs and a separate 256 MiB diagnostic. Initial search
completed, but incremental indexing hit unsupported SIMD instructions; the
report recommends deferring product integration.

## Pins and isolation

- Xerj public source: `35ccd192508027cccc1b3e69f3b6721cb17cac64`.
- Corpus: mini-pod `e359a799946933c10b2c406d9b30c7a810ab15c2`, regular Rust and
  Markdown files under `crates`, `bins`, `guest`, `docs`, plus BRD and README.
- Four JSONL diagnostic records are **synthetic**, not observed incidents.
- Linux musl executable, `--locked --no-default-features`, release optimization
  with thin LTO / 16 codegen units. Rust target CPU is generic `x86-64` rather
  than upstream's `x86-64-v2`, matching mini-pod's current TCG CPU baseline.
- The builder base is pinned by digest. Exact Rust and Alpine package versions,
  Cargo.lock hash, builder image ID, binary hashes and build flags are recorded.
  Alpine build-tool package downloads are not a reproducible package mirror.
- VM: `VmRequired`, `AccelerationPolicy::SoftwareOnly`, `NetworkPolicy::Isolated`,
  one vCPU, 1024 MiB guest RAM, 2048 MiB host RSS budget, 2048 MiB virtual disk,
  3072 MiB host storage budget. No Warm Pool and no published host ports.
- The host verifies the actual QEMU command has `tcg,tb-size=32` and `-nic none`;
  the guest rejects any interface other than loopback. Source fetching/building
  uses the network on the host. All index/query measurements run offline in VM.
- Xerj is a copied workload, checked by SHA-256 in the guest. The base VM bundle
  remains signed; this spike does not change the production bundle.
- Xerj's server and indexer inherit the exec process group. The guest driver
  owns their lifetime, and mini-pod destroys the entire VM in a `finally` block.

## Run

From the repository root in PowerShell:

```powershell
cargo build --release -p sandboxd -p sandbox-cli
./scripts/benchmarks/xerj/build.ps1
python scripts/benchmarks/xerj/run.py prepare
python scripts/benchmarks/xerj/run.py run --runs 3 --ram-mib 1024
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
```

`run.py` currently selects `.cache/bundles-perf/8c7be5d/x86_64` and
`.cache/keys/dev-bundle.pub`, the existing local signed fixture. Its manifest
hash is recorded; adapt these two paths to another signed fixture explicitly.
Source, binary, Docker build volume, payload, raw responses, logs and state live
outside Git under `.cache/xerj-spike` (Docker volume `minipod-xerj-build-35ccd192`).
No public release binary or proprietary Query-1 model is used.
The executable is gzip-compressed and copied in 8 MiB pieces to respect the
current CLI's 16 MiB per-copy cap. The guest reassembles and decompresses it,
then verifies its SHA-256 before starting measurements. Transfer and unpack
times are recorded separately from indexing and search latency.

## Protocol

The 32 queries and relevant file paths are fixed **before querying** and their
hash is recorded. There are 28 positive known-item questions (8 symbol, 8 English,
8 Vietnamese, 4 synthetic-log) and 4 negatives. The Vietnamese questions mostly
target the Vietnamese BRD; this is not a cross-language semantic benchmark.

`autoindex --no-semantic --no-graph --workers 1 --plan no-vectors` indexes the
corpus. Queries use the same fixed `multi_match` BM25 body with `name^5`,
`defs^3`, `title^2`, `body`, `text`, `code`, and `message`, `best_fields`, OR,
and five hits. This is direct engine retrieval, not the mapping-aware Xerj CLI,
MCP, reranking, graph retrieval, or answer generation.

Each fresh VM performs one initial index, one first pass of all questions, five
warm rounds with a rotating order, an unchanged reindex, and a new-file freshness
probe. HTTP failures, partial shards and timed-out results are errors, never
relabelled as misses. Quality uses file hit@1, file hit@5, MRR@5 and negative
empty-result counts. Labels are known relevant files, not exhaustive relevance
judgements, so this is not recall@5. Repeated rounds are latency samples, not
additional independent quality questions.
Incremental-index probes run after the frozen search set. Their failures are
retained in `probes.tsv` and make `integration_checks_passed` false; they do not
erase valid initial-index/query measurements or count as successful reindexing.

Latency is measured by the guest's monotonic clock around a complete local HTTP
request/response using a new loopback connection. It includes JSON response
transfer, excludes host IPC and process startup, and does not rely on the
engine's `took` field. First pass is not a cold-disk guarantee: indexing and
metadata reads already touched the data. Percentiles use nearest rank.

RAM has separate measures: server `/proc/<pid>/status` VmHWM, server/indexer RSS
sampled every 200 ms, guest MemAvailable, and Windows QEMU working set sampled
every 500 ms (plus the OS peak working set). The indexer's observed HWM can miss
a final short peak. Summed process RSS double-counts shared pages. Neither guest
RSS nor allocated guest RAM is presented as host RSS.

Storage includes actual allocated guest blocks (`st_blocks * 512`) and logical
bytes, with server data and autoindex state separate. Host physical allocation
uses `GetCompressedFileSizeW`; its sandbox total also includes the payload, ext4
overhead, output evidence and qcow2 metadata. A cleanup must report
`AllResourcesCleaned` with no remaining sandbox overlay.
Storage snapshots follow `POST /_flush`, whose shard status is checked. The
pinned server's per-index flush route does not expand `spike-*` wildcards.

## Harness checks

```powershell
python -m unittest discover -s scripts/benchmarks/xerj -p test_harness.py -v
cargo check --all-targets
```

`build.ps1` also builds/runs two std-only Rust tests for the guest HTTP and memory
parsers. The HTTP reader deliberately rejects chunked framing and oversized,
truncated or error responses rather than accidentally measuring corrupt data.

## CPU compatibility follow-up

The [CPU follow-up report](../../../docs/benchmarks/xerj-bm25-tcg-simd-windows-x86_64.md)
records the observed outcome: SSSE3 alone still traps at an SSE4.1 instruction;
Nehalem-v1 completed all six reindex probes and all three freshness checks.

Keep the existing Xerj executable and `guest-bench` unchanged to isolate the CPU
effect. Build and run CPU variants as follows:

```powershell
python scripts/benchmarks/xerj/cpu_spike.py ssse3
python scripts/benchmarks/xerj/run.py run --runs 1 --ram-mib 1024 --cpu-profile ssse3
python scripts/benchmarks/xerj/cpu_spike.py nehalem
python scripts/benchmarks/xerj/run.py run --runs 3 --ram-mib 1024 --cpu-profile nehalem
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
```

`cpu_spike.py` creates a detached checkout of mini-pod
`b279064c6791e9b9803e628f6b248877094a1759` at `.cache/xerj-spike/cpu-source`.
It changes only the x86 TCG CPU argument and its existing assertion in
`sandbox-vmm/src/launch.rs`; the generated diff and daemon hash are recorded.
It refuses unrelated edits. Builds use a separate `.cache/xerj-spike/cpu-target`
and copy the daemon into the spike's `bin` directory. Product source, normal
`target/release/sandboxd.exe`, process containment, IPC and NIC settings are intact.

The `ssse3` profile selects `qemu64,+ssse3` and rejects unexpected SSE4/AVX/POPCNT
in the guest. The `nehalem` profile selects the versioned model `Nehalem-v1` and
requires SSSE3, SSE4.1, SSE4.2 and POPCNT. Both the harness and analyzer validate
the actual QEMU arguments and guest CPU flags. The analyzer also preserves
invalid-opcode traps and refuses to mark integration checks passed if any exist.
`--cpu-profile default` retains the original daemon and CPU behavior.

## Log retrieval follow-up

The [log retrieval report](../../../docs/benchmarks/xerj-bm25-tcg-log-search-windows-x86_64.md)
compares the baseline with `message-boost` on Nehalem-v1. This profile changes
only `message` to `message^8` in the original `multi_match`; the code fields,
OR operator, five-hit limit, corpus, binary and 32 known-item labels stay fixed.
The request builder accepts only query text and a profile, never relevance
labels or query categories. The weight is tuned on the four known synthetic
logs, not validated as a general production default.

```powershell
python scripts/benchmarks/xerj/run.py prepare --search-profile message-boost
python scripts/benchmarks/xerj/run.py run --runs 3 --ram-mib 1024 --cpu-profile nehalem
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
# Control: prepare --search-profile baseline, then run on the same CPU.
```

`prepare` also adds eight supplemental requests from `log-validation.json`:
four reordered/subset log queries and four queries containing an absent term.
These are synthetic sanity checks derived from the fixture, not blind held-out
data. That follow-up recorded 40 requests in six rounds per VM; the strict-log
follow-up below adds eight more. Headline quality and latency
still use only the original 32; supplemental checks are reported separately.
The analyzer checks the correct log message, so finding another record from the
same JSONL file cannot count as success. It validates every round's response and
reports changes in log results across warm rounds. OR queries can return a log
that matches only part of a request; the absent-term probes expose this limit.

Run metadata captures the exact request bodies and their hashes. The harness
checks prepared request hashes before execution. `run` consumes that prepared
manifest; `--search-profile` selects requests only when used with `prepare`.
`message-and` is retained solely to reproduce the failed compound-query pilot:
its `dis_max` shape degraded code ranking in the pinned engine. Do not use it as
the chosen log profile. The report retains this failure and the diagnostic
query matrix separately from the final performance measurements.

This spike does not establish production capacity, multi-tenant authorization,
host filesystem indexing safety, neural retrieval quality, or cross-platform
performance. Compare its resource cost and misses before deciding on integration.

## Strict log matching follow-up

The [strict log report](../../../docs/benchmarks/xerj-bm25-tcg-strict-log-windows-x86_64.md)
evaluates `message-filter`. It retains the `message^8` scoring request and adds
a `post_filter`: documents without `message` pass; documents with `message`
must match every analyzed query term in that field (`match`, operator AND).
This is lexical token matching, not a quoted phrase or byte-exact match. Code
keeps its OR scoring query. The gate is a retrieval rule, not an authorization
boundary; other log schemas need explicit validation.

```powershell
python scripts/benchmarks/xerj/run.py prepare --search-profile message-filter
python scripts/benchmarks/xerj/run.py run --runs 3 --ram-mib 1024 --cpu-profile nehalem
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
# Control: prepare --search-profile message-boost, then run on the same CPU.
```

Preparation now includes eight further cases from `strict-log-validation.json`,
for a total of 48 requests per round (32 original + 16 supplemental). The added
cases cover capitalization/punctuation, reordered subsets, terms split across
different log records, substrings and an absent term. Original query/fixture
files remain unchanged. All supplemental cases were fixed before the pilot;
they are still synthetic fixture checks, not held-out production evidence.

`strict_log_quality` reports the 12 positive record checks and eight negative
log checks separately from overall retrieval quality. Negative log checks may
return code hits: the requirement is no log in the top five. Every round is
validated; `log_changes_across_warm_rounds` exposes inconsistent log answers.
Use the report's comparison against the original baseline to assess code
rank, top-five order and score preservation, not just aggregate Hit@5.

The `message-rrf` profile is retained only to reproduce the diagnostic
alternative: two lexical branches (code OR, message AND), weights 1/2 and RRF
constant 60. It requires no embeddings or model. The chosen `message-filter`
profile keeps BM25 scores and does not use fusion. The previous `dis_max` and
`bool.should` ranking problems do not imply this specific `bool.must/filter`
form fails; its actual results and scores are checked in the new evidence.

## First-pass and warm-tail latency follow-up

The [latency report](../../../docs/benchmarks/xerj-bm25-tcg-latency-windows-x86_64.md)
compares `message-filter` with `message-mapped-topk`. The latter keeps the same
log AND gate, removes only the unmapped `text` field and sets
`track_total_hits: false`. It still asks for five hits; exact total hit counts
are no longer part of its response contract. Index record counts are measured
separately via `_count`.

The six-VM comparison preserved retrieval quality but rejected the candidate
as a performance improvement: first-pass p95 regressed in two of three pairs,
warm p95 regressed in all three, and warm outliers remained. Names such as
`optimized-1` identify the experimental arm, not a successful optimization.

The guest HTTP driver now sends headers/body from one buffer with TCP_NODELAY,
retaining a new connection per request, timeouts and response caps. Both arms
of the new comparison use this same driver; historical results with the old
driver are not treated as a controlled measurement of the client change.
No warm-up query is inserted before the first pass. End-to-end guest HTTP
latency remains the main metric; `took` and `elapsed_minus_took_ms` are only
diagnostics, not proof of network time or of a particular root cause.

Rebuild only the measurement driver with the existing cached builder (leave the
pinned Xerj executable unchanged), then prepare/run each profile:

```powershell
$latencyHarness = (Resolve-Path scripts/benchmarks/xerj).Path
$latencyOutput = (Resolve-Path .cache/xerj-spike/bin).Path
docker run --rm --network none --mount "type=bind,source=$latencyHarness,target=/harness,readonly" --mount "type=bind,source=$latencyOutput,target=/out" minipod-xerj-builder:35ccd192 sh /harness/build-guest.sh
python scripts/benchmarks/xerj/run.py prepare --search-profile message-mapped-topk
python scripts/benchmarks/xerj/run.py run --runs 1 --ram-mib 1024 --cpu-profile nehalem
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
```

The recorded comparison uses six fresh VMs in order control/optimized,
optimized/control, control/optimized. All 48 requests and six rounds are
unchanged. The analyzer reports nearest-rank p99, warm counts over 100 ms and
the five slowest first/warm requests, including all supplemental queries.
Headline first/warm metrics still use the original 32 questions. The report
does not infer the absence of rare outliers from one good percentile.

`message-filter-topk` (count flag only) and `message-index-topk` are diagnostic
profiles. The index-name gate was rejected because it admitted partial log
matches; do not use it as a validated strict-log query. Retained requests and
per-profile results make that failure reproducible.

The pinned engine does not guarantee that `track_total_hits: false` saves
counting work: the `scored_columnar` call enables count early termination only
for `Limit(n)`, and the final response can cap an already tallied total. Treat
the flag as an experimental response-contract change, not an established speedup.

## Profiling first-pass and warm outliers

The [profiling report](../../../docs/benchmarks/xerj-bm25-tcg-profiling-windows-x86_64.md)
keeps the pinned Xerj executable, Nehalem-v1 and `message-filter` requests.
Rebuild only the standalone guest driver using the offline command above.

```powershell
python scripts/benchmarks/xerj/run.py prepare --search-profile message-filter
python scripts/benchmarks/xerj/run.py run --runs 1 --ram-mib 1024 --cpu-profile nehalem --profiling http
python scripts/benchmarks/xerj/analyze.py .cache/xerj-spike/runs/<run-directory>
python scripts/benchmarks/xerj/profile_analysis.py .cache/xerj-spike/runs/<run-directory>
```

`--profiling http` records connect, send, first byte, complete body and EOF
timestamps. `counters` also snapshots all server threads' `/proc` scheduler
counters, process faults and read bytes before/after each request. Those
snapshots substantially perturb request cadence on TCG: use them to diagnose
CPU/I/O, never as uninstrumented latency. Counter windows include snapshot work;
summed runqueue time across threads is not an exclusive part of request latency.
Counters not requested in HTTP-only mode are `NA`/null, not a measured zero.
Full counter analysis refuses disabled scheduler statistics or absent CPU data.

`--profiling no-cache` adds the pinned engine's `XERJ_DISABLE_QUERY_CACHE=1`
to the server with the same full counter instrumentation. Every profiling
mode runs an additional 48 requests with `profile: true` AFTER the six measured
rounds. Xerj deliberately bypasses the whole-result cache for those requests;
its `xerj_timing` exposes measured query/fetch phases, not function-level stacks
or independent measurements for all ES-shaped breakdown fields.

`--server-workers 2` sets the existing `TOKIO_WORKER_THREADS` override only
for the server. Zero keeps upstream's default (minimum 64 Tokio workers in
this pin); autoindex configuration is unchanged. This is an experimental
spike option, not a product default. Use `--profiling off` for final latency
comparison. All arms retain 48 queries, six rounds and fresh isolated VMs.

Host samples include QEMU CPU time/page faults; profiling uses 100 ms sampling
and before/after guest-clock probes. Clock probes give offset bounds, not
exact timestamp alignment; no probe runs during the query rounds. Thread
inventory is taken once before queries, including in uninstrumented arms.
