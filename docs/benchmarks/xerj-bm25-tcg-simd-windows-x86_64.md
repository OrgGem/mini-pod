# Xerj BM25 / TCG có SSSE3 và Nehalem — 2026-11-29

**Đã gỡ được lỗi SIGILL trong workload thử bằng `Nehalem-v1`: 6/6 reindex
thành công trên 3 VM mới, tìm thấy file mới ở 3/3 lượt, không có invalid-opcode
trap. Chỉ bật SSSE3 chưa đủ:** một VM `qemu64,+ssse3` vẫn lỗi 2/2 reindex,
chuyển từ lệnh SSSE3 sang lệnh SSE4.1 chưa được CPU đó cung cấp.

Đây là phần tiếp nối [spike CPU mặc định](xerj-bm25-tcg-windows-x86_64.md).
Phần [đo tiếp chất lượng log](xerj-bm25-tcg-log-search-windows-x86_64.md) giữ
Nehalem-v1 và binary này, so sánh query cũ với trọng số `message` mới.
Kết quả cho phép tiếp tục thử adapter tùy chọn với yêu cầu CPU tường minh;
chưa đủ để bật search mặc định vì chất lượng tìm log và giới hạn RAM nhỏ vẫn
chưa được giải quyết. Không triển khai adapter hay đổi CPU mặc định của sản phẩm.

**Các yếu tố được giữ nguyên**

- Xerj public source
  [`35ccd192508027cccc1b3e69f3b6721cb17cac64`](https://github.com/xerj-org/xerj/tree/35ccd192508027cccc1b3e69f3b6721cb17cac64),
  `1.0.0-rc.105`; working tree source sạch. Không build lại Xerj.
- Binary SHA-256: `6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239`.
  Guest measurement binary: `30475185f68ff8a3fcd233c24bfc3547cbb49c3ca3fbd8658b6324bcd84f5ddf`.
- Corpus mini-pod `e359a799946933c10b2c406d9b30c7a810ab15c2`: 92 file,
  3.484.440 byte; 32 câu hỏi và nhãn liên quan giữ nguyên. Query SHA-256:
  `a099f4013774a516617aa6d1b402e20ead47b1b8e4983159258ee3f9aabf2f1e`.
- Cùng Windows 10 Pro 19045, Ryzen 7 7840HS, QEMU
  `11.1.0 (v11.1.0-12130-ge470268ff4)`, signed guest bundle và cấu hình BM25
  `--no-semantic --no-graph --workers 1 --plan no-vectors`.
- Mỗi VM: 1 vCPU, 1024 MiB guest RAM, host RSS budget 2048 MiB,
  `-accel tcg,tb-size=32`, `-nic none`, loopback trong guest, không mở port host.
- 32 query lượt đầu và 160 query warm mỗi VM; lấy mẫu RAM guest 200 ms,
  host 500 ms; đo độ trễ quanh HTTP loopback bằng monotonic clock trong guest.

Daemon thử được build từ mini-pod `b279064c6791e9b9803e628f6b248877094a1759` trong
detached checkout riêng. Phần runtime tại commit này giống bản `e359a79` của
spike trước; diff chỉ thêm `-cpu` cho x86 TCG và sửa assertion tương ứng trong
checkout thử. Windows Job Object, handle whitelist, IPC, signed bundle, network
và resource budgets dùng nguyên luồng runtime hiện có. Daemon bình thường trong
`target/release` được giữ nguyên. Xem [script build](../../scripts/benchmarks/xerj/cpu_spike.py),
[diff SSSE3](xerj-bm25-tcg-simd-evidence/ssse3/launcher.patch) và
[diff Nehalem](xerj-bm25-tcg-simd-evidence/nehalem/launcher.patch).

**Xác nhận lỗi CPU**

| CPU TCG | Số VM | Kết quả reindex | Instruction lỗi | Tìm thấy file mới |
| --- | ---: | --- | --- | --- |
| Mặc định, số đo trước | 3 | 0/6 thành công | `pmaddubsw`, ELF `0xf005b0` | 0/3 |
| `qemu64,+ssse3` | 1 | 0/2 thành công | `packusdw`, ELF `0xf005a8` | 0/1 |
| `Nehalem-v1` | 3 | **6/6 thành công** | **Không ghi nhận trap** | **3/3** |

Harness và analyzer đều kiểm tra CPU argument thực tế và `/proc/cpuinfo`.
Lượt SSSE3 không có SSE4.1/SSE4.2/AVX/POPCNT. Các lượt Nehalem xác nhận
`ssse3`, `sse4_1`, `sse4_2`, `popcnt`; QEMU vẫn chạy TCG.

Kernel IP của lượt SSSE3 quy về offset ELF `0xf005a8` sau khi trừ địa chỉ mapping
và cộng `0x422000`, offset segment executable. Cùng binary trong
[disassembly đã lưu](xerj-bm25-tcg-evidence/fault-disassembly.txt) có lệnh
`packusdw` tại vị trí này. Intrinsic tương ứng cần SSE4.1 theo
[tài liệu Rust](https://doc.rust-lang.org/core/arch/x86_64/fn._mm_packus_epi32.html).
QEMU liệt kê `Nehalem-v1` đáp ứng ABI x86-64-v2 trong
[bảng CPU model chính thức](https://www.qemu.org/docs/master/system/qemu-cpu-models.html).

Kết quả xác nhận cấu hình Nehalem cụ thể gỡ hai lỗi đã quan sát. Chưa xác định
tập CPU feature nhỏ nhất, chưa chứng minh mọi đường chạy Xerj đều tương thích.
Không sửa hoặc bỏ qua memory governor để đạt kết quả.

**Reindex và freshness trên Nehalem**

| Chỉ số | Lượt 1 | Lượt 2 | Lượt 3 |
| --- | ---: | ---: | ---: |
| Index lần đầu | 70,26 s | 65,67 s | 61,08 s |
| Reindex không đổi dữ liệu | 9,08 s | 9,78 s | 8,74 s |
| Reindex sau thêm file | 30,35 s | 28,61 s | 29,39 s |
| Trạng thái hai lệnh reindex | Exit 0 | Exit 0 | Exit 0 |
| Kết quả tìm sentinel | `freshness.txt` | `freshness.txt` | `freshness.txt` |
| Invalid-opcode trap | 0 | 0 | 0 |
| `integration_checks_passed` của harness | true | true | true |

Reindex không đổi giữ 92 file / 3.719 record / generation 1. Sau thêm file,
autoindex xác nhận 93 file / 3.720 record / generation 2, và search trả lại đúng
file mới. Đây là kiểm tra cả trạng thái đã index và khả năng truy xuất, ngoài
exit code. Tên `integration_checks_passed` chỉ áp dụng các kiểm tra của harness,
không thay thế 7 release gate của mini-pod.

**Benchmark search và chất lượng**

| Độ trễ | Lượt Nehalem 1 | Lượt Nehalem 2 | Lượt Nehalem 3 |
| --- | ---: | ---: | ---: |
| Lượt đầu p50 | 25,58 ms | 19,23 ms | 18,18 ms |
| Lượt đầu p95 | 240,07 ms | 179,01 ms | 121,78 ms |
| Lượt đầu max | 679,80 ms | 449,06 ms | 436,00 ms |
| Warm p50 | 11,99 ms | 9,44 ms | 10,36 ms |
| Warm p95 | 24,62 ms | 15,24 ms | 14,58 ms |
| Warm max | 31,76 ms | 26,78 ms | 32,55 ms |

So với CPU mặc định đã đo, warm p95 nằm trong vùng gần nhau
(Nehalem 14,58–24,62 ms; trước 17,64–22,95 ms), nhưng lượt đầu p95 lớn hơn
(121,78–240,07 ms; trước 30,19–75,37 ms). Index đầu cũng lâu hơn số cũ
54,91–57,51 s. Chưa tách được tác động CPU model, cache và tải host; không kết luận
Nehalem tăng tốc. Các lượt chạy tuần tự, không cố định xung nhịp hay độc chiếm host.
Lượt đầu đã theo sau indexing, không phải cold disk.

Ba lượt Nehalem có **576 query hợp lệ**, cùng các chỉ số chất lượng với bản cũ:

| Nhóm | Hit@1 | Hit@5 | MRR@5 |
| --- | ---: | ---: | ---: |
| Symbol, 8 câu | 8/8 | 8/8 | 1,000 |
| Tiếng Anh, 8 câu | 2/8 | 7/8 | 0,5625 |
| Tiếng Việt, 8 câu | 8/8 | 8/8 | 1,000 |
| Log giả lập, 4 câu | 0/4 | 0/4 | 0,000 |
| Tổng positive, 28 câu | 18/28 | **23/28 (82,1%)** | 0,7321 |

Negative trả rỗng 3/4 câu; rank của file liên quan không đổi qua các vòng warm.
Đây là known-item file retrieval với query DSL đã khóa, không phải recall toàn
corpus hay benchmark đa ngôn ngữ. CPU model không giải quyết việc query gộp code
và log đưa code lên trước log.

Lượt SSSE3 duy nhất: index đầu 47,82 s, warm p50/p95 7,34/11,10 ms, warm max
210,21 ms, cùng chỉ số chất lượng. Hai probe reindex chết sau 0,68/0,44 s;
không dùng những thời gian này làm thời gian reindex thành công.

**RAM và storage**

| RAM, MiB | Nehalem 1 | Nehalem 2 | Nehalem 3 |
| --- | ---: | ---: | ---: |
| Server VmHWM toàn lượt | 264,35 | 250,16 | 258,12 |
| Server RSS đỉnh quan sát lúc query | 190,24 | 174,37 | 186,15 |
| Indexer VmHWM đỉnh quan sát | 129,77 | 133,29 | 130,21 |
| Server + indexer RSS cùng mẫu, cao nhất | 388,12 | 371,44 | 379,53 |
| QEMU peak working set trên host | 687,02 | 677,50 | 682,08 |

Server data ngay sau index đầu vẫn **6,60 MiB allocated** ở cả ba lượt,
bằng số cũ. Sau hai reindex thành công và thêm file: server data **7,89 MiB**,
autoindex state **9,63 MiB**, tổng **17,52 MiB allocated**. Binary giữ nguyên
153,82 MiB (gzip 37,44 MiB). Số cuối lượt bao gồm generation mới; đỉnh RAM toàn
lượt cũng bao gồm reindex thực thi, trong khi baseline bị crash sớm ở bước đó.

Sampling vẫn có thể bỏ lỡ đỉnh ngắn của indexer; tổng RSS có thể đếm lặp trang
chung. Guest RAM, process RSS và host RSS là các đại lượng riêng.

**Kết quả để quyết định bước tiếp theo**

Đã gỡ được blocker CPU trong phép thử Nehalem. Có thể tiếp tục thiết kế adapter
guest tùy chọn với CPU baseline được công bố và kiểm tra trước khi chạy. Chưa nên
đổi mặc định của sản phẩm hoặc bật search cho mọi sandbox: cần cải thiện tìm log,
đo corpus thực lớn hơn, first-pass latency và mức RAM khả dụng. Lượt 256 MiB trước
đó bị memory circuit breaker chặn; spike này không chạy lại hoặc điều chỉnh nó.

[Summary SSSE3](xerj-bm25-tcg-simd-evidence/ssse3/summary.json) và
[summary Nehalem](xerj-bm25-tcg-simd-evidence/nehalem/summary.json) chứa query-level
rank, latency, RAM, CPU flags, crash traces và build provenance. Các thư mục cùng
cấp giữ timing/memory TSV, log reindex, query freshness, mapping, flush và manifest
SHA-256 của toàn bộ raw. Raw ở `.cache/xerj-spike/runs/20261128T193513Z-1024m-ssse3`
và `.cache/xerj-spike/runs/20261128T193719Z-1024m-nehalem`.

Kiểm tra: 6 Python harness test qua; `cargo check --all-targets` qua ở checkout
chính và checkout CPU thử. Cả 4 VM mới đều dọn sạch `AllResourcesCleaned`, không
còn overlay; SHA-256 Xerj và guest driver khớp bản trước. Xem
[cách chạy lại](../../scripts/benchmarks/xerj/README.md#cpu-compatibility-follow-up).

Chưa chạy full workspace tests, benchmark nhiều VM, hardware acceleration,
corpus lớn, sửa/xóa file hay mọi CPU model. Kết quả này xác nhận workload đã đo
trên một host; chưa phải xác nhận sẵn sàng phát hành search tool.
