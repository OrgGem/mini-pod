# Xerj BM25 / Nehalem-v1: tìm log — 2026-11-29

Đọc tiếp [spike chặn log khớp thiếu từ](xerj-bm25-tcg-strict-log-windows-x86_64.md),
giữ source/binary này và kiểm tra bảo toàn điểm/thứ hạng code.

**Đã cải thiện log từ 0/4 trong top 5 lên đúng 4/4 record ở hạng 1 trên cả
3 VM mới.** Chỉ đổi trọng số trường `message` thành `message^8`; source và binary
Xerj giữ nguyên. Tổng Hit@5 tăng từ 23/28 lên 27/28. Cả 6 reindex và 3 kiểm tra
freshness của cấu hình mới đều qua, không có SIGILL/invalid-opcode trap.

**Quyết định: giữ ở mức spike, chưa bật search mặc định hoặc tích hợp adapter.**
Kết quả đủ để tiếp tục đánh giá một profile tìm log tùy chọn, nhưng chưa đủ làm
query chung cho mọi loại dữ liệu: một câu code tụt hạng và log khớp thiếu từ vẫn
được đưa lên top. Trọng số 8 được chỉnh trên bốn log giả lập đã biết.

Đây là phần tiếp nối [spike CPU Nehalem](xerj-bm25-tcg-simd-windows-x86_64.md).
CPU mặc định của mini-pod, BRD và các API sản phẩm không thay đổi.

**Điều kiện và phương pháp**

- Xerj public source `35ccd192508027cccc1b3e69f3b6721cb17cac64`, working tree
  sạch; không build lại. Binary SHA-256
  `6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239`.
- Guest measurement binary cũng giữ nguyên, SHA-256
  `30475185f68ff8a3fcd233c24bfc3547cbb49c3ca3fbd8658b6324bcd84f5ddf`.
- Corpus mini-pod `e359a799946933c10b2c406d9b30c7a810ab15c2`: 92 file,
  3.484.440 byte, 3.719 record sau index. Bốn record log là dữ liệu giả lập.
- 32 câu hỏi và nhãn gốc không đổi; SHA-256
  `a099f4013774a516617aa6d1b402e20ead47b1b8e4983159258ee3f9aabf2f1e`.
  Đo known-item file Hit@1/Hit@5/MRR@5, không phải recall toàn corpus.
- Cùng host Windows 10 Pro 19045 / Ryzen 7 7840HS, QEMU
  `11.1.0 (v11.1.0-12130-ge470268ff4)`, signed guest bundle và daemon thử
  `cf38638c5744f7b63fc9f36454f8bc9ac353c5308f637c190cce9cd58d40aa3a`.
- Mỗi VM: TCG `Nehalem-v1`, 1 vCPU, 1024 MiB guest RAM, host RSS budget
  2048 MiB; `-nic none`, chỉ loopback. Kiểm tra CPU argument thực tế và flags
  `ssse3`, `sse4_1`, `sse4_2`, `popcnt`. BM25 không semantic/graph/vector.
- Một lượt đối chứng mới dùng query cũ, ba lượt xác nhận dùng `message^8`.
  Mỗi VM chạy 40 request × 6 vòng: 32 câu gốc + 8 kiểm tra log bổ sung.
  Chỉ 32 câu gốc vào bảng chất lượng/độ trễ; vòng lặp không tăng số câu độc lập.
  Cùng tám kiểm tra chạy ở cả đối chứng và cấu hình mới.
- Metadata lưu toàn bộ request và SHA-256. Query builder chỉ nhận text và
  profile, không đọc category, ID hoặc nhãn đáp án để chọn index/trường.

**Đã xác định được gì về lỗi 0/4**

Log đã có trong index; request gốc ưu tiên `name^5`, `defs^3`, `title^2` và
trộn code/log bằng OR. Ma trận chẩn đoán trên cùng VM tìm riêng `message`
đưa đúng cả bốn record lên hạng 1. Đổi duy nhất `message` thành `message^8`
cũng đưa chúng lên hạng 1; điểm của các code hit trong mẫu chẩn đoán giữ nguyên.
Bỏ trường `text` không có trong mapping không cần thiết để đạt kết quả đó.

Một pilot ghép `dis_max` giữa code và `match message` AND đã thất bại:
Hit@5 chỉ 10/28, log vẫn 0/4 và nhiều code hit cùng điểm 1. Dạng `bool.should`
trong ma trận chẩn đoán tìm được log nhưng cũng làm phẳng điểm code. Không chọn
hai dạng này. Đây là hành vi quan sát ở query shape cụ thể trên bản ghim;
chưa sửa engine hoặc kết luận mọi compound query đều lỗi. Xem
[pilot thất bại](xerj-bm25-tcg-log-evidence/failed-dis-max/summary.json) và
[ma trận chẩn đoán](xerj-bm25-tcg-log-evidence/diagnostic/summary.json).

Profile cuối giữ `multi_match`, `best_fields`, OR, size 5 và toàn bộ trường cũ;
chỉ thay trọng số `message`. Không dùng nhãn để tự định tuyến câu hỏi log.

**Chất lượng: giống nhau trên ba lượt xác nhận**

| Chỉ số | Baseline mới | `message^8`, mỗi VM |
| --- | ---: | ---: |
| Tổng positive Hit@1 | 18/28 | 22/28 |
| Tổng positive Hit@5 | 23/28 (82,1%) | 27/28 (96,4%) |
| Tổng positive MRR@5 | 0,7321 | 0,8690 |
| Symbol Hit@1 / Hit@5 | 8/8 / 8/8 | 8/8 / 8/8 |
| Tiếng Anh Hit@1 / Hit@5 | 2/8 / 7/8 | 2/8 / 7/8 |
| Tiếng Anh MRR@5 | 0,5625 | 0,5417 |
| Tiếng Việt Hit@1 / Hit@5 | 8/8 / 8/8 | 8/8 / 8/8 |
| Log: đúng record ở hạng 1 | 0/4 | 4/4 |
| Negative gốc trả rỗng | 3/4 | 3/4 |
| Bổ sung: query log đảo/thay bớt từ, đúng record hạng 1 | 0/4 | 4/4 |
| Bổ sung: có từ vắng mặt, **không** trả log trong top 5 | 4/4 | **0/4** |

Chỉ `e05` (“collect stdout stderr execution deadline”) giảm hạng file liên quan
từ 2 xuống 3; các câu ngoài log còn lại giữ hạng. `e08` về Warm Pool vẫn trượt
top 5. Bốn negative gốc giữ kết quả như cũ; điều đó không phủ định vấn đề khớp
thiếu từ của bốn kiểm tra bổ sung.

Analyzer kiểm tra message của đúng record, không chấp nhận record khác trong
cùng `events.jsonl`. Tám câu bổ sung được viết trước pilot đầu, nhưng dựa trên
fixture đã biết: **không phải tập kiểm thử thực tế mù/held-out**. Bốn câu có từ
`absentlogtoken293a` vẫn trả một log trong top 5 vì OR; tăng trọng số làm giới
hạn này rõ hơn. Không tuyên bố đã đạt tìm kiếm AND hay exact-match.

Không có thay đổi hạng file hoặc kết quả record log qua năm vòng warm. Ba VM
mới có 720 response hợp lệ (576 cho bộ gốc, 144 bổ sung). HTTP error, timeout,
partial shard đều bị analyzer từ chối, không được tính thành miss.

**Độ trễ và index/reindex**

| Chỉ số | Baseline mới, 1 VM | Boost 1 | Boost 2 | Boost 3 |
| --- | ---: | ---: | ---: | ---: |
| Lượt đầu p50, ms | 18.26 | 29.06 | 21.43 | 21.66 |
| Lượt đầu p95, ms | 165.34 | 209.42 | 129.47 | 202.51 |
| Lượt đầu max, ms | 444.74 | 656.36 | 579.56 | 512.40 |
| Warm p50, ms | 9.78 | 13.18 | 11.12 | 12.25 |
| Warm p95, ms | 13.04 | 19.18 | 15.71 | 18.63 |
| Warm max, ms | 26.94 | 35.46 | 19.69 | 33.06 |
| Index đầu, s | 74.04 | 75.09 | 85.82 | 80.18 |
| Reindex không đổi, s | 9.51 | 12.98 | 10.64 | 11.94 |
| Reindex thêm file, s | 36.43 | 42.56 | 33.41 | 41.20 |

Đo quanh HTTP loopback trong guest, gồm response transfer, không gồm IPC host;
percentile nearest-rank. Lượt đầu theo sau indexing nên không phải cold disk.
Hai VM chẩn đoán bị loại khỏi bảng hiệu năng. Đối chứng mới và ba lượt mới chạy
tuần tự, không khóa xung hoặc độc chiếm host; một đối chứng chưa đủ kết luận
chênh lệch nhỏ là do query hay nhiễu máy.
Index đầu diễn ra trước khi chạy query; không thể quy chênh lệch thời gian
index đầu giữa các lượt cho trọng số `message` mới.

Hai probe reindex mỗi VM đều exit 0: 6/6 ở cấu hình mới, 2/2 ở đối chứng.
Reindex không đổi giữ generation 1; thêm file thành 93 file / 3.720 record /
generation 2 và trả đúng `freshness.txt` ở cả bốn VM. Không invalid-opcode trap.
`integration_checks_passed` chỉ là các kiểm tra harness này, không phải các
release gate của mini-pod.

**RAM và dung lượng**

| Chỉ số | Baseline mới, 1 VM | Boost 1 | Boost 2 | Boost 3 |
| --- | ---: | ---: | ---: | ---: |
| Server VmHWM, MiB | 279.32 | 272.98 | 249.47 | 244.22 |
| Server RSS đỉnh quan sát lúc query, MiB | 206.13 | 207.57 | 179.63 | 177.68 |
| Indexer VmHWM đỉnh quan sát, MiB | 129.70 | 130.51 | 129.74 | 130.97 |
| Server + indexer RSS cùng mẫu, MiB | 400.70 | 397.01 | 375.66 | 362.48 |
| QEMU peak working set host, MiB | 707.44 | 698.46 | 677.80 | 672.85 |
| Server data sau index đầu, MiB allocated | 6.60 | 6.60 | 6.60 | 6.60 |
| Server data cuối lượt, MiB allocated | 7.90 | 7.90 | 7.90 | 7.90 |
| Autoindex state cuối lượt, MiB allocated | 9.63 | 9.63 | 9.63 | 9.63 |

Dung lượng server được lấy sau global flush thành công; autoindex state được
tính riêng. Binary vẫn 153,82 MiB, gzip 37,44 MiB. Số data cuối lượt bao gồm
reindex và file mới; đây là allocated blocks trong guest, không phải dung lượng
qcow2 vật lý trên host. Summary còn giữ host allocation riêng.

Guest sampling 200 ms, host 500 ms cộng OS peak working set. Indexer có thể có
đỉnh ngắn bị bỏ lỡ; cộng RSS có thể đếm lặp trang chung. Server VmHWM toàn lượt
bao gồm indexing/reindex, không chỉ query. Không suy ra 256 MiB VM chạy được từ
số đo process; mức 256 MiB từng bị memory governor chặn và chưa thử lại.

**Nghiệm thu và quyết định tích hợp**

Đã xử lý 0/4 trong phạm vi fixture bằng query nhỏ, đồng thời xác nhận Nehalem-v1
vẫn chạy index/reindex ổn định. Chưa chọn profile này làm mặc định: cần đo tập
log thực lớn hơn và câu hỏi chưa dùng chỉnh trọng số, chốt ý nghĩa OR/AND hoặc
phạm vi tìm code/log tường minh, rồi kiểm tra cập nhật/xóa record. Không cần
thay source Xerj để thu được cải thiện đã đo.

9 Python harness tests và `cargo check --all-targets` qua. Sáu VM của toàn lượt
công việc (pilot, diagnostic, ba xác nhận, một đối chứng) đều báo
`AllResourcesCleaned`, không còn overlay hay tiến trình VM của spike.
Source Xerj sạch, SHA-256 binary/guest driver/daemon thử/signed bundle khớp
bản trước; daemon sản phẩm bình thường giữ nguyên.

[Summary cấu hình mới](xerj-bm25-tcg-log-evidence/message-boost/summary.json),
[summary đối chứng](xerj-bm25-tcg-log-evidence/baseline/summary.json), các
`first-pass-responses.json`, TSV và log cùng thư mục cho phép kiểm tra số liệu.
`raw-manifest.json` lưu SHA-256 toàn bộ raw còn giữ tại `.cache/xerj-spike/runs`.
[README](../../scripts/benchmarks/xerj/README.md#log-retrieval-follow-up) ghi cách
chạy lại; script ma trận chẩn đoán cũng được lưu trong evidence.

Chưa chạy full workspace tests, corpus thực lớn, tải đồng thời, sửa/xóa record,
hardware acceleration hoặc nền tảng khác. Rủi ro còn lại là log khớp thiếu từ,
tuning trên fixture nhỏ và chi phí RAM/first-pass; chưa phải bản search tool
sẵn sàng phát hành.
