# Xerj BM25 / Nehalem-v1: profiling lượt đầu và warm outlier — 2026-11-29

Tiếp nối [spike latency](xerj-bm25-tcg-latency-windows-x86_64.md). Giữ query
strict-log `message-filter`, source/binary Xerj đã ghim và CPU `Nehalem-v1`.
Chưa tích hợp adapter tìm kiếm hoặc thay mặc định sản phẩm.

**Kết luận:** xác nhận vai trò lớn của whole-result cache và đo được outlier
ở nhiều pha HTTP/CPU, nhưng chưa xác định đến function-level stack. Không
chọn 2 worker làm mặc định: mẫu này giảm warm max nhưng không cải thiện
first-pass nhất quán. **Tiếp tục hoãn tích hợp**, còn điều kiện guest task
limit của bundle benchmark cần kiểm chứng lại.

**Phương pháp**

Đo HTTP theo từng mốc: connect, gửi xong request, byte đầu, nhận đủ body và
EOF. Giữ một kết nối mới/request, TCP_NODELAY, buffer request chung, timeout,
response cap và kiểm tra HTTP framing. Bộ đo thường (`off`) vẫn dùng đường
request cũ; các số profiling được báo riêng.

Chế độ counter lấy `/proc/PID/task/TID/schedstat` trước/sau request, cùng CPU
ticks, minor/major faults và read bytes của tiến trình. Theo tài liệu kernel,
[schedstat](https://docs.kernel.org/scheduler/sched-stats.html) cung cấp thời
gian chạy/chờ runqueue và số lần được lập lịch; các counter của
[/proc](https://docs.kernel.org/filesystems/proc.html) phải được đọc dưới dạng
chênh lệch. Counter window bao gồm phần snapshot; tổng runqueue của nhiều
thread không phải một thành phần độc lập để cộng vào elapsed. Thread biến mất
được báo rõ thay vì coi counter bị thiếu là zero.

Pilot bật được `sched_schedstats` nhưng có 147 thread; snapshot trước/sau tốn
trung vị khoảng 350 ms mỗi request. Vì overhead này thay đổi cadence đáng kể,
thêm chế độ `http` không lấy counter để tìm outlier với overhead nhẹ hơn. Có
một lần đọc tiến độ guest ở pilot sau khi đủ 336 request đã hoàn tất, trong
phần reindex; không dùng timing reindex của pilot làm phép A/B.

Sau sáu vòng chuẩn, các chế độ profiling chạy thêm 48 request `profile: true`.
Source ghim [bỏ qua whole-result cache khi profile](https://github.com/xerj-org/xerj/blob/35ccd192508027cccc1b3e69f3b6721cb17cac64/engine/crates/xerj-engine/src/index.rs#L26540);
do đó không dùng chúng để đo warm cache. Chỉ lấy `xerj_timing.query_phase_nanos`
và `fetch_phase_nanos`; các breakdown ES khác không được instrument riêng.
Một lượt `XERJ_DISABLE_QUERY_CACHE=1` kiểm tra thêm cơ chế cache, không sửa
query, corpus hoặc scoring.

Host ghi QEMU CPU time/page faults mỗi 100 ms khi profiling, 500 ms khi đo
thường; RAM/storage sampling giữ cùng cơ chế. Clock probes trước/sau guest
workload cho khoảng offset giữa hai clock; không coi UTC bằng nhau là đã
đồng bộ chính xác. Không chạy compiler trong lúc đo VM.

**Giả thuyết worker pool và điều kiện cố định**

Source ghim [đặt tối thiểu 64 Tokio worker](https://github.com/xerj-org/xerj/blob/35ccd192508027cccc1b3e69f3b6721cb17cac64/engine/crates/xerj-server/src/main.rs#L3742),
kể cả VM 1 vCPU; đây là mặc định upstream cho tải read-under-write lớn. Spike
thử override sẵn có `TOKIO_WORKER_THREADS=2` riêng server để kiểm tra chi phí
scheduling trên TCG, giữ nguyên autoindex `--workers 1` và cấu hình indexer.
Không suy diễn rằng ít worker luôn tốt trên tải đồng thời hoặc host nhiều CPU.

- Xerj commit `35ccd192508027cccc1b3e69f3b6721cb17cac64`, binary SHA-256
  `6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239`.
  Không rebuild/patch Xerj hoặc bật neural/model.
- Driver pilot: `6bc1347a267437d6e0a1b6744c991b59e2e858dfa7cef5577c9f98c984054356`.
  Driver dùng sau pilot: `45365114494d3c4482ac764d4ad52884b56996c2dd6c5ad09130ed71525a9a3e`.
  Build riêng bằng cached builder và `--network none`.
- Cùng signed bundle, daemon Nehalem, Windows 10 Pro / Ryzen 7 7840HS,
  QEMU 11.1.0; TCG `tb-size=32`, `Nehalem-v1`, 1 vCPU, guest 1024 MiB,
  host RSS budget 2048 MiB, `-nic none`. Không đổi API/runtime/BRD.
- Corpus `e359a799946933c10b2c406d9b30c7a810ab15c2`: 92 file, 3.484.440 byte,
  3.719 record; query/nhãn và 16 kiểm tra log bổ sung giữ nguyên.
  Mỗi VM benchmark 48 query × 6 vòng; các request engine-profile bổ sung tách
  riêng. Không thêm query prewarm vào benchmark chuẩn.

**Kết quả chẩn đoán — tách khỏi benchmark thường**

Các percentile dưới đây dùng đủ 48 query/vòng; warm gồm 240 request/VM.
`first` là lần đầu của query sau khi index đã xây xong, không phải cold boot
hay lần đọc đầu tiên từ đĩa chưa có page cache.

| Diagnostic | Worker override | First p95 (ms) | Warm p95 (ms) | Warm max (ms) |
| --- | ---: | ---: | ---: | ---: |
| counters-1 (pilot) | default | 335.304 | 26.606 | 237.877 |
| http-default | default | 306.567 | 26.652 | 240.280 |
| http-two | 2 | 209.502 | 17.843 | 32.459 |
| no-cache (full counters) | default | 258.999 | 252.023 | 694.510 |

1. **Whole-result cache giải thích phần lớn chênh lệch first/warm.** Khi
   cache bị tắt, warm CPU p50/p95 còn 113.16/233.33 ms, gần first
   116.69/234.40 ms. Ở pilot có cache, warm CPU p50/p95 chỉ 13.57/26.05 ms.
   Đây là bằng chứng cơ chế kết hợp source ghim; không dùng hai driver/mode
   khác nhau để công bố một tỷ lệ tăng tốc chính xác. `profile: true` sau
   warm vẫn thực thi query thật: ví dụ `http-default` engine-e01 có
   query phase 445.18 ms, fetch 2.14 ms trên tổng 460.43 ms.
2. **Không thấy server chờ đọc đĩa vật lý trong các cửa sổ đã đo.** Hai lượt
   full-counter đều có tổng major faults = 0 và read bytes = 0 cho first,
   warm và engine-profile; không có thread biến mất giữa snapshot. Minor
   faults vẫn có. Điều này không loại trừ page faults phía host, lazy
   allocation hay TCG translation; cũng không chứng minh mọi cold start
   trên dữ liệu lớn sẽ không I/O-bound.
3. **Warm outlier không nằm chủ yếu ở chờ EOF.** Trong `http-default`,
   request `3-n01` mất 240.280 ms: connect 46.452 ms, send 31.382 ms,
   chờ byte đầu 156.741 ms và chờ EOF 2.727 ms; API `took` là 56 ms.
   Không được quy toàn bộ phần ngoài `took` cho một hàm engine. Cửa sổ host
   bao quanh request dài 328.456 ms, QEMU dùng 328.125 ms CPU, có 517 page
   faults; cửa sổ bao gồm sai số clock/sampling và CPU của mọi QEMU thread.
4. **Có chi phí CPU/lập lịch, chưa có stack để quy cho một hàm cụ thể.**
   Pilot outlier `1-v07` có elapsed 237.877 ms, server CPU 209.224 ms và
   tổng runqueue 129.031 ms; riêng snapshot đã 529.956 ms ngoài HTTP timer.
   Không cộng các số này thành phân rã elapsed. Source đặt worker tối thiểu
   64; thread inventory thấy 147 thread (136 tên `xerj-rt`) ở default và
   17 (6 `xerj-rt`) khi override 2. Tên thread không chứng minh tất cả là
   async worker; runtime còn có blocking/background threads.

Không bật tính năng debug-profiling hay rebuild Xerj. Chưa thu được guest
function-level flamegraph hoặc trace TCG translation; không gọi một tương
quan CPU/page fault là bằng chứng xác định JIT, GC hay disk stall.

**Benchmark thường: sáu VM mới, profiling off**

Chạy tuần tự theo thứ tự dưới đây, 3 VM/default và 3 VM/2-worker, cùng driver
cuối đã ghim. First p95/max và warm p95 dùng 32 query gốc; hai cột all-warm
dùng đủ 48 query (240 warm request/VM). Percentile là nearest-rank, không
gộp diagnostic vào mẫu này. Host revision ghi trong metadata là `0ee089b`
cùng thay đổi harness chưa commit, định danh bằng hash driver/harness.

| Run | First p95 | First max | Warm p95 | All-warm p95 | All-warm max | All-warm >100 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| default-1 | 196.329 | 662.467 | 16.873 | 16.873 | 30.764 | 0 |
| two-1 | 483.539 | 1,030.692 | 22.870 | 23.481 | 59.663 | 0 |
| two-2 | 428.842 | 988.512 | 30.106 | 24.914 | 55.995 | 0 |
| default-2 | 231.879 | 550.875 | 28.348 | 27.843 | 306.132 | 1 |
| default-3 | 417.061 | 727.174 | 22.670 | 22.670 | 233.626 | 1 |
| two-3 | 187.861 | 493.753 | 12.908 | 12.680 | 26.660 | 0 |

Đơn vị thời gian: ms. Trung vị p95 theo VM: first **231.879 → 428.842**,
warm **22.670 → 22.870** khi đổi default → 2 worker. Warm >100 ms là
**2/720 → 0/720**, max **306.132 → 59.663 ms**. Không có outlier trong
720 mẫu không chứng minh đã loại bỏ tail. Hai lượt 2-worker đầu bất lợi
cho first-pass; lượt cuối tốt hơn. Không lấy riêng lượt cuối để tuyên bố thắng.

Không chạy compiler đồng thời trong các lượt đo, nhưng host **không độc
chiếm**: kiểm tra cuối phát hiện một WHPX VM của workspace khác đã chạy từ
2026-11-24. Không dừng workload đó và chưa đo tải toàn host để tách tác động.
Vì thế biến động giữa VM chưa được quy chắc chắn cho worker count.

**Chất lượng, RAM, index và reindex**

- Cả 10 workload VM giữ nguyên top-5 ID/thứ tự/score so với control trước:
  **3.072 response** được đối chiếu (4 × 336 diagnostic + 6 × 288 thường).
  Hit@1 22/28, Hit@5 27/28, MRR 0.875; `e08` vẫn miss. Strict logs giữ
  12/12 positive rank 1 và 8/8 negative không có log hit. Đây là 48 query
  lặp lại, không phải 3.072 câu hỏi chất lượng độc lập.
- Cả 10 workload VM hoàn thành unchanged/changed reindex, generation
  **1 → 2**, record **3.719 → 3.720**, tìm thấy file mới; không SIGILL,
  không invalid-opcode trap. Không có vector mapping/neural model.
- Sáu lượt thường: startup Xerj **5.88–7.56 s**, initial index
  **69.69–96.43 s**, unchanged reindex **9.27–17.64 s**, changed reindex
  **31.18–55.18 s**. Đây không phải thời gian boot mini-pod.
- Query-phase server RSS: default **177.34–188.98 MiB**, 2-worker
  **108.71–112.75 MiB**. Server VmHWM cả vòng đời **183.22–253.17 MiB**;
  server+indexer RSS peak lấy mẫu **303.80–375.36 MiB**. Các peak lấy mẫu
  có thể bỏ sót đỉnh ngắn; không đồng nhất với host RSS.
- Host QEMU peak working set **621.23–687.02 MiB**, physical sandbox storage
  peak **212.31–224.69 MiB**; guest minimum MemAvailable **550.50–630.94 MiB**.
- Initial `xerj-data`: logical **4.505 MB**, allocated **6,922,240 byte**.
  Sau reindex: logical khoảng **4.627 MB**, allocated **8,294,400–8,298,496 byte**.
  Autoindex state riêng: logical **9,898,630**, allocated **10,096,640 byte**.
  Không gọi riêng `xerj-data` là toàn bộ chi phí lưu trữ: còn state, binary,
  corpus, logs và overlay. MB ở số logical là decimal; MiB ở RAM là 2^20 byte.

**Điều kiện bundle chưa đạt để suy ra khả năng tích hợp**

Sau matrix, một VM probe riêng dùng đúng bundle/daemon/CPU và được destroy
sạch. [Kết quả probe](xerj-bm25-tcg-profiling-evidence/bundle-capability.json)
cho thấy kernel có controller `pids`, root `cgroup.subtree_control` trống,
exec nằm trong `/minipod-exec-…` nhưng **không có `pids.max`**.

Agent đang chạy có SHA-256
`0b5c35b87b3650c8d02afdbeb0857ce54ac76201adc0f1daeb562ead157bd568`, khớp
entry `guest_agent` của manifest; PID 1 cũng khớp entry `tiny_init`.
Đây không phải phát hiện hash/signature mismatch. Tuy nhiên source hiện tại
[`main.rs`](../../guest/sandbox-agent/src/main.rs) yêu cầu limit 128 task,
và [`supervisor_unix.rs`](../../guest/sandbox-agent/src/supervisor_unix.rs)
phải bật `+pids`/ghi `pids.max` hoặc từ chối exec. Tên thư mục bundle
`8c7be5d` không đủ chứng minh hành vi agent bằng source hiện tại.

Do đó benchmark chỉ có giá trị với **fixture đã ghi hash và năng lực thực tế
trên**, không chứng minh Xerj chạy được dưới limit 128. Default server một
mình đã có 147 thread. Cần build/re-sign bundle từ source xác định, xác minh
agent và task cap trong guest, rồi đo lại cả server/indexer dưới cap trước
khi tích hợp. Không bỏ biên an toàn để giữ benchmark xanh. Lượt này giữ
nguyên bundle để không đổi điều kiện A/B; chưa sửa pipeline/bundle.

**Kiểm tra và chứng cứ**

- [Evidence directory](xerj-bm25-tcg-profiling-evidence/): mỗi VM có summary,
  timings, memory, CPU, query đầu, thread inventory khi có, reindex và acceptance.
  Diagnostic thêm HTTP/counter table, engine timing summary, clock probes và
  host correlation. Full raw responses/thread snapshots ở `.cache/`, không
  đưa toàn bộ vào Git; manifest lưu hash, không bảo đảm cache tồn tại về sau.
- [Comparison](xerj-bm25-tcg-profiling-evidence/comparison.json),
  [order](xerj-bm25-tcg-profiling-evidence/profiling-benchmark-order.json) và
  [verification](xerj-bm25-tcg-profiling-evidence/verification.json): 10 workload
  VM, 1 capability VM, **3.461 raw files** kiểm hash; Xerj worktree sạch,
  source/binary/bundle/daemon/query pins không đổi. Production daemon không đổi.
- 6 guest-driver tests và 16 Python harness tests pass;
  [cargo check --all-targets](xerj-bm25-tcg-profiling-evidence/cargo-check.log) pass.
  Mọi VM của experiment trả `AllResourcesCleaned`, không overlay còn lại,
  daemon cuối có active sandboxes = 0. VM WHPX của workspace khác giữ nguyên.
- Chưa chạy full workspace/end-of-phase gate, live Linux/macOS, held-out log
  corpus, tải đồng thời hay function-level profiler. Chưa chứng minh gỡ hết
  warm outlier hoặc giảm first-pass ổn định. Chưa tích hợp Xerj vào sản phẩm.
