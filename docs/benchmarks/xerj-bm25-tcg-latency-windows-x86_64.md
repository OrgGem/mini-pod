# Xerj BM25 / Nehalem-v1: lượt đầu và warm outlier — 2026-11-29

Follow-up: [profiling, worker-count benchmark and bundle qualification](xerj-bm25-tcg-profiling-windows-x86_64.md).
The measurements below remain the earlier latency experiment.

**Giữ được chất lượng, nhưng chưa tìm được tối ưu query đủ tốt để tích hợp.**
Sáu VM A/B mới giữ nguyên top 5/điểm ở toàn bộ 1.728 response. Ứng viên B có
trung vị p95 lượt đầu 415,96 ms so với A 279,63 ms; warm p95 24,08 ms so với
20,82 ms. B vẫn có outlier 224,84 ms. Không chọn B thay query strict-log hiện
tại; sửa client đo không chứng minh đã giải quyết nguyên nhân outlier.

Tiếp nối [spike log khớp đủ từ](xerj-bm25-tcg-strict-log-windows-x86_64.md).
Phạm vi chỉ gồm query và bộ đo; chưa tích hợp search adapter hoặc thay CPU
mặc định của mini-pod.

**Thay đổi được thử**

- Bộ đo HTTP guest ghép header/body vào một buffer và bật `TCP_NODELAY`.
  Vẫn mở kết nối mới cho mỗi request, giữ timeout, response cap và phạm vi timer.
  Theo [Rust TcpStream](https://doc.rust-lang.org/std/net/struct.TcpStream.html#method.set_nodelay),
  tùy chọn này tắt Nagle. Đây là cách loại một khả năng gây trì hoãn ở client,
  không phải bằng chứng Nagle là nguyên nhân các outlier đã thấy.
- Đối chứng A: `message-filter` từ spike trước, code OR và log token AND.
- Ứng viên B: `message-mapped-topk`, giữ nguyên filter và trọng số, bỏ duy nhất
  field `text` không có trong mapping corpus này, đặt `track_total_hits: false`.
  Vẫn lấy top 5; không dùng nhãn/category để điều hướng request. Exact total hits
  không thuộc hợp đồng response của B; số record index đo riêng bằng `_count`.

Trong source đã ghim, `TrackTotalHits::False` không bảo đảm giảm công đếm:
`index.rs::scored_columnar` chỉ bật early termination cho `Limit(n)`, còn True/
False giữ exact walk ở đường này; phần xuất total có thể chỉ chặn giá trị được
báo. Vì vậy không diễn giải cờ này như một tối ưu engine đã được xác nhận.

**Chẩn đoán và phép so sánh**

Một VM chẩn đoán dùng driver cũ thử A và ba biến thể query (192 request × 6
vòng). Hai biến thể `message-filter-topk` và B giữ nguyên top 5/điểm của cả 48
query. `message-index-topk`, nhận diện log bằng `_index`, bị loại: cả tám
negative log đều lọt log khớp thiếu từ, đồng thời đổi kết quả code `e04/e05`.
Giữ [kết quả chẩn đoán](xerj-bm25-tcg-latency-evidence/diagnostic/diagnostic-comparison.json)
để tái hiện; không dùng timing của VM này để tuyên bố tăng tốc vì các profile
chung cache và có thứ tự khác nhau.

Sau đó cố định B và driver mới trước khi chạy sáu VM mới, tuần tự theo thứ tự
**A1, B1, B2, A2, A3, B3**. Mỗi VM chạy 48 query × 6 vòng; không thêm query
prewarm. Cả hai nhánh dùng cùng driver mới. Các lượt cũ dùng driver cũ chỉ là
tham chiếu lịch sử, không phải phép A/B tách riêng tác động của `TCP_NODELAY`.

Latency đo bằng monotonic clock trong guest, gồm toàn bộ HTTP request/response,
loại IPC host. Lượt đầu chạy sau index, không phải cold disk. Percentile dùng
nearest-rank: headline lượt đầu 32 mẫu, warm 160 mẫu của 32 query gốc; thêm
warm toàn bộ 48 query (240 mẫu/VM) để không bỏ sót outlier ở bộ log bổ sung.
`took` và `elapsed - took` chỉ phục vụ chẩn đoán: scope/độ phân giải clock khác
nhau, phần chênh không thể coi là riêng network hoặc riêng scheduler.

Host không được độc chiếm hoặc khóa xung. Chỉ có ba VM mỗi nhánh; các vòng
warm lặp cùng query không phải mẫu chất lượng độc lập, cũng không chứng minh
tần suất outlier trên tải dài hạn. Index chạy trước query nên chênh lệch thời
gian index giữa A/B không phải lợi ích của query mới. Không thay đổi profile
sau khi thấy kết quả của từng lượt trong batch.

**Điều kiện giữ nguyên**

- Xerj `35ccd192508027cccc1b3e69f3b6721cb17cac64`, source sạch, binary SHA-256
  `6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239`.
  Không rebuild hoặc patch Xerj, không bật neural/model/embedding.
- Driver mới SHA-256
  `423c30c9ecd42b278cb9de4edffbbf5ac3e6e8877ba2395fc2208913410bc637`,
  rebuild riêng offline bằng cached builder `minipod-xerj-builder:35ccd192`,
  `--network none`. Driver cũ của diagnostic:
  `30475185f68ff8a3fcd233c24bfc3547cbb49c3ca3fbd8658b6324bcd84f5ddf`.
- Cùng daemon Nehalem, signed bundle và host Windows 10 Pro / Ryzen 7 7840HS
  của spike trước; QEMU `11.1.0 (v11.1.0-12130-ge470268ff4)`.
  Mỗi VM TCG `Nehalem-v1`, `tb-size=32`, 1 vCPU, RAM 1024 MiB, host RSS budget
  2048 MiB, `-nic none`; xác minh flags SSSE3/SSE4.1/SSE4.2/POPCNT.
- Corpus `e359a799946933c10b2c406d9b30c7a810ab15c2`: 92 file, 3.484.440 byte,
  3.719 record gồm bốn log JSONL giả lập. Query/nhãn và 16 kiểm tra bổ sung
  không đổi. Không dùng corpus hiện tại thay corpus đã ghim.

**Kết quả chất lượng và độ trễ**

Ở cả sáu VM: 12/12 log positive đúng record hạng 1, 8/8 negative không có log
trong top 5. 28 query code/tài liệu/negative giữ nguyên ID, thứ tự và điểm so
với query gốc trước khi chỉnh log. Đối chiếu thêm cả 48 query qua sáu vòng và
sáu VM không có thay đổi top 5/điểm. Headline vẫn Hit@1 22/28, Hit@5 27/28,
MRR@5 0,875; negative gốc rỗng 3/4, `e08` vẫn trượt top 5. Không đổi nhãn để
làm đẹp chất lượng.

Đơn vị bảng sau là ms, ngoại trừ cột số request. A = control, B = optimized
(tên artifact của ứng viên, không có nghĩa đã tối ưu thành công).

| VM, thứ tự đo | First p50 | First p95 | First max | Warm p95 | Warm p99 | Warm max | All warm max | All warm >100 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 99.75 | 263.11 | 601.81 | 18.10 | 102.72 | 217.32 | 217.32 | 2 |
| B1 | 166.62 | 415.96 | 777.96 | 24.08 | 31.34 | 41.58 | 41.58 | 0 |
| B2 | 91.06 | 201.34 | 530.88 | 23.86 | 29.96 | 37.20 | 109.22 | 1 |
| A2 | 106.99 | 279.63 | 652.26 | 21.53 | 26.60 | 27.05 | 33.51 | 0 |
| A3 | 122.25 | 304.32 | 673.31 | 20.82 | 30.77 | 36.72 | 36.72 | 0 |
| B3 | 155.41 | 420.61 | 1058.53 | 28.63 | 153.41 | 224.84 | 224.84 | 2 |

Trung vị lấy trên ba p95 của ba VM mỗi nhánh, không phải pooled p95. B chậm
hơn về first p95 ở 2/3 cặp và warm p95 ở cả 3/3 cặp. Toàn bộ warm có 2/720
request trên 100 ms ở A, 3/720 ở B; mẫu quá nhỏ để suy ra xác suất outlier dài
hạn. B2 còn cho thấy warm core max 37,20 ms che mất outlier log bổ sung
109,22 ms nếu chỉ nhìn 32 query gốc.

Chi tiết outlier: A1 vòng 3 `v01` mất 217,32 ms, `took` 46 ms; B2 vòng 1
`c07` mất 109,22 ms, `took` 11 ms; B3 vòng 3 `s03` mất 224,84 ms, `took`
71 ms. Bộ đo mới vẫn thấy độ trễ ngoài `took` đáng kể. Với first-pass B3,
`s01` mất 1.058,53 ms, `took` 870 ms; `e02` mất 420,61 ms, `took` 408 ms.
Như vậy không thể quy toàn bộ vấn đề lượt đầu cho client TCP. Chưa có trace
để phân biệt cache/JIT, engine work, guest scheduler và host scheduling.

Đối chứng A với client mới có first p95 263–304 ms và warm p95 18–22 ms,
thấp hơn 350–427 ms và 32–36 ms của ba lượt filter lịch sử. Đây chỉ là quan
sát giữa các batch khác thời điểm; không đủ để gán mức cải thiện đó cho client.
Outlier lịch sử 424 ms cũng không được coi là đã loại bỏ khi batch này vẫn
còn outlier 217–225 ms.

**RAM, storage và reindex**

| VM | Index, s | Reindex không đổi, s | Reindex thêm file, s | Server HWM, MiB | Query RSS, MiB | Indexer HWM, MiB | RSS cộng cùng mẫu, MiB | QEMU peak host, MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 93.69 | 13.33 | 45.54 | 251.73 | 185.76 | 131.61 | 377.58 | 687.53 |
| B1 | 93.88 | 12.67 | 45.71 | 246.74 | 178.23 | 131.65 | 370.41 | 682.59 |
| B2 | 79.43 | 13.08 | 42.47 | 264.18 | 199.16 | 131.43 | 381.74 | 696.05 |
| A2 | 111.54 | 12.18 | 37.63 | 256.58 | 193.79 | 131.29 | 381.29 | 687.73 |
| A3 | 88.16 | 14.73 | 41.24 | 267.96 | 207.21 | 126.68 | 385.86 | 694.30 |
| B3 | 95.32 | 11.56 | 45.22 | 270.84 | 196.86 | 129.76 | 391.30 | 697.75 |

Allocated server data sau index đầu 6,60 MiB ở mọi VM; cuối lượt khoảng
7,91 MiB, autoindex state 9,63 MiB. Đo sau flush; cuối lượt có thêm file mới.
Binary Xerj vẫn 153,82 MiB. Guest sampling 200 ms, host 500 ms cộng OS peak;
RSS cộng có thể đếm lặp trang chung, sampled HWM indexer có thể bỏ lỡ đỉnh ngắn.
Không thấy lợi ích storage từ thay đổi query.

12/12 probe reindex ở sáu VM A/B qua: generation 1 khi không đổi, generation
2 / 3.720 record sau thêm file; freshness 6/6. Tính cả diagnostic: bảy VM,
14 probe, không SIGILL/invalid-opcode trap; đều `AllResourcesCleaned`, không
còn overlay hoặc tiến trình spike sau phép đo.

**Kiểm tra và quyết định**

14 Python harness tests, ba Rust guest-driver tests và `cargo check --all-targets`
qua. Đã xác minh 3.131 raw file theo SHA-256, source Xerj sạch, binary Xerj,
daemon Nehalem, daemon sản phẩm và bundle giữ nguyên. Chỉ guest driver đo được
rebuild; không sửa BRD, API/runtime sản phẩm hoặc CPU profile.

Giữ client gửi một buffer + TCP_NODELAY cho harness và các metric p99/tail để
đo tiếp, nhưng **không nhận B làm tối ưu hiệu năng, không tích hợp adapter hoặc
bật search mặc định trong lượt này**. Điểm cần giải quyết tiếp là xác định
chi phí lượt đầu trong engine/TCG và phần ngoài `took` bằng profiling; muốn
gán tác dụng riêng cho sửa client cần A/B driver cũ/mới cùng query, điều kiện
host và thứ tự kiểm soát. Chưa làm các phép đo đó trong spike này.

**Bằng chứng và cách tái hiện**

[Thứ tự chạy](xerj-bm25-tcg-latency-evidence/run-order.json), summary/TSV/response
đầu tiên và log của từng VM nằm trong thư mục evidence. Mỗi VM có manifest
SHA-256 cho toàn bộ raw còn trong `.cache/xerj-spike/runs`; các response warm
được đối chiếu đầy đủ trước khi lưu gate `repeat-acceptance.json`.

[Hướng dẫn chạy lại](../../scripts/benchmarks/xerj/README.md#first-pass-and-warm-tail-latency-follow-up)
và [script thứ tự A/B](xerj-bm25-tcg-latency-evidence/run-comparison.py) giữ
profile, số vòng và quality gate. Script từ chối ghi đè `latency-ab-order.json`
đã có; khi chạy một experiment mới cần giữ bản cũ rồi dùng một workspace/cache
thử nghiệm riêng. Không chạy compiler song song với sáu lượt đo.

Chưa chạy full workspace tests, tải đồng thời, log thực held-out/lớn, VM
256 MiB hoặc nền tảng khác. Rủi ro còn lại: outlier chưa rõ nguyên nhân và
chất lượng trên fixture nhỏ không bảo đảm chất lượng dữ liệu thực; chưa phải
cổng nghiệm thu release.
