# Xerj BM25 / Nehalem-v1: log phải khớp đủ từ — 2026-11-29

Phần [đo tiếp độ trễ lượt đầu và warm outlier](xerj-bm25-tcg-latency-windows-x86_64.md)
giữ chất lượng làm điều kiện bắt buộc và so sánh query trên cùng client đo mới.

**Đã chặn log khớp thiếu từ trong bộ thử mà giữ chất lượng code:** trên cả ba VM
mới, 12/12 trường hợp log trả đúng record ở hạng 1; 8/8 trường hợp âm tính không
có log trong top 5. Với 24 câu code/tài liệu và bốn negative gốc, thứ hạng file,
thứ tự top 5 và điểm BM25 giữ nguyên so với query gốc. Reindex 6/6 thành công,
freshness 3/3 qua, không có SIGILL/invalid-opcode trap.

Tiếp nối [spike tăng trọng số log](xerj-bm25-tcg-log-search-windows-x86_64.md).
Thay đổi chỉ ở query/harness; source và binary Xerj, guest driver, Nehalem-v1,
corpus và query gốc giữ nguyên. Chưa tích hợp adapter hoặc đổi mặc định sản phẩm.

**Cách xử lý được chọn**

Giữ request `multi_match` BM25 OR với `name^5`, `defs^3`, `title^2`, `body`,
`text`, `code`, `message^8`, `best_fields`, size 5. Thêm `post_filter`:

```json
{"bool": {"should": [
  {"bool": {"must_not": [{"exists": {"field": "message"}}]}},
  {"match": {"message": {"query": "<query text>", "operator": "and"}}}
], "minimum_should_match": 1}}
```

Record không có `message` đi qua; record có `message` phải chứa đủ các query
term đã được analyzer xử lý. Đây là token AND, không phải phrase hay khớp byte
nguyên văn. Không tự tách từ phía host, không đọc nhãn/category để định tuyến,
không lọc thủ công sau khi đã lấy top 5. Code vẫn dùng OR; negative log có thể
trả code hit, miễn không có log khớp thiếu từ trong top 5.

Bản ghim chuyển `post_filter` thành `bool.must` + `filter` trong API
(`engine/crates/xerj-api/src/es_compat.rs`, `split_post_filter`). Dạng này thực tế
giữ đúng điểm code, khác hai dạng `dis_max`/`bool.should` thất bại ở spike trước.
Không suy diễn rằng mọi compound query đều lỗi.

**Chẩn đoán trước khi khóa phương án**

Một VM chạy cùng 48 query qua ba profile: `message-filter`, query gốc và RRF
có sẵn của Xerj (hai nhánh lexical: code OR, message AND; weight 1/2, k=60).
Cả filter và RRF đạt 12/12 positive, 8/8 negative, giữ thứ tự top 5 của 28 câu
không phải log. Chọn filter vì giữ nguyên scoring query và điểm BM25, không cần
thêm cơ chế fusion hay trọng số RRF. RRF được giữ để tái hiện chẩn đoán, không
nằm trong phương án cuối; không dùng model/embedding ở bất kỳ profile nào.

[Comparison theo profile](xerj-bm25-tcg-strict-log-evidence/diagnostic/diagnostic-comparison.json)
lưu từng query, rank và record. Pilot chứa đối chứng cố ý trượt log, nên không
dùng gate gộp các profile trong summary để đánh giá phương án đã chọn. Không
đưa số đo pilot vào bảng hiệu năng: các profile dùng chung cache, thứ tự khác
nhau và có một lần đọc tiến độ query qua CLI.

**Điều kiện phép đo**

- Xerj `35ccd192508027cccc1b3e69f3b6721cb17cac64`; SHA-256 binary
  `6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239`.
  Không rebuild hoặc patch source; working tree Xerj sạch.
- Cùng guest driver SHA-256
  `30475185f68ff8a3fcd233c24bfc3547cbb49c3ca3fbd8658b6324bcd84f5ddf`,
  signed bundle, daemon Nehalem và host Windows 10 Pro / Ryzen 7 7840HS của
  spike trước. QEMU `11.1.0 (v11.1.0-12130-ge470268ff4)`.
- Mỗi VM: TCG `Nehalem-v1`, 1 vCPU, 1024 MiB RAM, host RSS budget 2048 MiB;
  `-nic none`, guest chỉ loopback. CPU argument và flags SSSE3/SSE4.1/SSE4.2/
  POPCNT được kiểm tra. Không đổi CPU mặc định của mini-pod.
- Corpus mini-pod `e359a799946933c10b2c406d9b30c7a810ab15c2`: 92 file,
  3.484.440 byte, 3.719 record. Bốn record JSONL vẫn là log giả lập.
- 32 query/nhãn gốc SHA-256
  `a099f4013774a516617aa6d1b402e20ead47b1b8e4983159258ee3f9aabf2f1e` và tám
  kiểm tra log cũ không đổi. Thêm tám kiểm tra trước pilot: chữ hoa/dấu câu,
  đảo/thay bớt từ, từ nằm ở hai record khác nhau, substring và từ vắng mặt.
- Mỗi VM benchmark chạy 48 request × 6 vòng. Headline chất lượng/độ trễ chỉ
  dùng 32 query gốc; 16 bổ sung báo riêng. Ba VM filter có 864 response hợp lệ
  (576 core, 288 bổ sung); không coi vòng lặp là câu hỏi độc lập mới.
- Một đối chứng mới dùng `message-boost` trên cùng bộ 48 query; ba VM mới dùng
  `message-filter` không chỉnh giữa chừng. Đối chiếu code với query gốc được
  đo lại trong pilot, không lấy `message-boost` từng tụt hạng làm chuẩn thấp hơn.

**Chất lượng ổn định trên ba lượt**

| Chỉ số | Query gốc, pilot | `message^8`, đối chứng mới | `message-filter`, mỗi VM |
| --- | ---: | ---: | ---: |
| Positive Hit@1 | 18/28 | 22/28 | 22/28 |
| Positive Hit@5 | 23/28 | 27/28 | 27/28 |
| Positive MRR@5 | 0,7321 | 0,8690 | 0,8750 |
| Tiếng Anh MRR@5 | 0,5625 | 0,5417 | 0,5625 |
| Log gốc đúng record hạng 1 | 0/4 | 4/4 | 4/4 |
| Toàn bộ positive log đúng record hạng 1 | 0/12 | 12/12 | 12/12 |
| Negative log không có log trong top 5 | 8/8 | 0/8 | 8/8 |
| Negative gốc trả rỗng | 3/4 | 3/4 | 3/4 |

`e05` về stdout/stderr/deadline trở lại hạng 2 từ hạng 3 của `message^8`.
Symbol và tiếng Việt vẫn 8/8 hạng 1; tiếng Anh vẫn 7/8 Hit@5. `e08` về Warm
Pool vẫn trượt top 5. Cả 28 câu không phải log giữ nguyên ID/thứ tự/điểm top 5
so với query gốc, không chỉ giữ file Hit@5. Không đổi rank file hay kết quả log
qua các vòng warm. Gate kiểm tra cả đúng record, không chỉ đúng file JSONL;
HTTP error, timeout hoặc partial shard là lỗi, không được tính thành miss.

Các ca bổ sung dựa trên fixture đã biết, **không phải tập log thực held-out**.
Trọng số `message^8` từ spike trước được giữ nguyên. Điều kiện AND loại lỗi
khớp thiếu từ đã thử, không chứng minh mọi tokenizer/schema/dữ liệu thực đều tốt.

**Độ trễ, index và reindex**

| Chỉ số | `message^8`, đối chứng mới | Filter 1 | Filter 2 | Filter 3 |
| --- | ---: | ---: | ---: | ---: |
| Lượt đầu p50, ms | 36.94 | 145.80 | 154.51 | 125.13 |
| Lượt đầu p95, ms | 208.60 | 402.60 | 426.99 | 349.85 |
| Lượt đầu max, ms | 848.87 | 935.58 | 748.12 | 802.65 |
| Warm p50, ms | 19.56 | 21.57 | 20.34 | 22.86 |
| Warm p95, ms | 29.74 | 31.59 | 36.49 | 33.47 |
| Warm max, ms | 38.55 | 423.67 | 57.59 | 40.82 |
| Index đầu, s | 108.69 | 119.48 | 95.94 | 109.36 |
| Reindex không đổi, s | 17.08 | 17.46 | 15.98 | 14.30 |
| Reindex thêm file, s | 51.56 | 51.10 | 47.31 | 52.48 |

Đo HTTP loopback bằng monotonic clock guest, gồm transfer response, loại IPC
host; percentile nearest-rank. Lượt đầu theo sau index, không phải cold disk.
Các VM chạy tuần tự trên host không độc chiếm/khóa xung, đối chứng chỉ một VM;
chưa tách chính xác chi phí filter khỏi nhiễu host. Index đầu chạy trước query nên
chênh lệch thời gian index đầu không thể quy cho query filter.

Đánh đổi quan sát được là lượt đầu p95 349,85–426,99 ms so với đối chứng
208,60 ms; warm p95 31,59–36,49 ms so với 29,74 ms. Lượt filter 1 còn có một
outlier warm 423,67 ms. Không coi p95 là trần độ trễ hoặc cam kết SLA.

Sáu probe reindex của ba VM filter đều exit 0; generation giữ 1 khi không đổi,
thành 2 / 3.720 record khi thêm file. Search tìm đúng `freshness.txt` ở 3/3 VM.
Đối chứng và pilot cũng qua reindex/freshness, không invalid-opcode trap.
`integration_checks_passed` là kiểm tra harness, không thay các release gate.

**RAM và storage**

| Chỉ số | `message^8`, đối chứng mới | Filter 1 | Filter 2 | Filter 3 |
| --- | ---: | ---: | ---: | ---: |
| Server VmHWM, MiB | 274.54 | 268.74 | 263.49 | 255.77 |
| Server RSS đỉnh lúc query, MiB | 207.98 | 202.77 | 201.08 | 196.45 |
| Indexer VmHWM đỉnh quan sát, MiB | 128.27 | 132.91 | 128.64 | 130.57 |
| Server + indexer RSS cùng mẫu, MiB | 391.30 | 393.41 | 381.99 | 379.52 |
| QEMU peak working set host, MiB | 702.90 | 703.80 | 736.01 | 691.45 |
| Server data sau index đầu, MiB allocated | 6.60 | 6.60 | 6.60 | 6.60 |
| Server data cuối lượt, MiB allocated | 7.91 | 7.91 | 7.91 | 7.91 |
| Autoindex state cuối lượt, MiB allocated | 9.63 | 9.63 | 9.63 | 9.63 |

Storage lấy sau global flush, tách server data và autoindex state; cuối lượt
có thêm file mới. Đây là allocated blocks trong guest; summary giữ host physical
allocation riêng. Binary vẫn 153,82 MiB, gzip 37,44 MiB. Guest RSS sampling
200 ms, host 500 ms cộng OS peak; có thể bỏ lỡ đỉnh indexer ngắn và đếm lặp
trang chung khi cộng RSS. VmHWM gồm cả index/reindex, không chỉ search.

**Kiểm tra và quyết định**

12 Python harness tests và `cargo check --all-targets` qua. Cả năm VM mới
(một pilot, ba filter, một đối chứng boost) dọn sạch `AllResourcesCleaned`,
không còn overlay hay tiến trình spike. Source/binary/guest driver/daemon/bundle
được đối chiếu hash với spike trước; không đổi API, BRD hoặc source sản phẩm.

Đã qua các điều kiện spike để tiếp tục thiết kế adapter tìm kiếm tùy chọn.
Chưa bật mặc định: predicate đang nhận diện log bằng trường `message`, cần
xác nhận mapping log thực và semantics AND khi tích hợp. Cần dữ liệu chưa dùng
để chỉnh query trước khi coi kết quả này là chất lượng chung; chi phí lượt đầu
và outlier độ trễ cũng cần được chấp nhận hoặc tối ưu theo workload đích.

[Summary filter](xerj-bm25-tcg-strict-log-evidence/message-filter/summary.json),
[đối chứng boost](xerj-bm25-tcg-strict-log-evidence/message-boost/summary.json),
[gate giữ chất lượng](xerj-bm25-tcg-strict-log-evidence/message-filter/retrieval-acceptance.json)
và TSV/response/log cùng thư mục giữ bằng chứng. Manifest SHA-256 liệt kê toàn
bộ raw còn ở `.cache/xerj-spike/runs`. Xem
[cách chạy lại](../../scripts/benchmarks/xerj/README.md#strict-log-matching-follow-up).

Chưa chạy full workspace tests, log thực lớn, tải đồng thời, sửa/xóa record,
VM 256 MiB hay nền tảng khác. Rủi ro còn lại là độ tổng quát của schema/tokenizer,
trọng số đã chỉnh trên fixture nhỏ và chi phí tài nguyên; chưa phải release gate.
