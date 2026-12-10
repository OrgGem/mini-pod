# Checkpoint thiết kế Native VMM cho Mini-pod

## Phạm vi ưu tiên từ 10/12/2026

Tập trung vào Windows x64 và Linux x86_64 với Linux guest, dùng đường chạy QEMU hiện có. Hai nền tảng này có thể nghiệm thu độc lập với thử nghiệm ARM64. Nhánh native tiếp theo là Linux ARM64 KVM. Hoãn N1-V, Darwin, snapshot/fork, tối ưu pool, VirtIO-FS và GPU. Các mục bên dưới lưu thiết kế dài hạn.

| Ưu tiên | Kết quả tại `cf60ac8` | Việc còn lại |
| --- | --- | --- |
| Windows x64 | QEMU/WHPX chạy đạt benchmark Phase 6. Trung vị 3 mẫu mỗi phép đo gồm cold spawn 1.275,98 ms, warm checkout 3,73 ms, container-ready cold 4.502,36 ms và warm 127,19 ms. | Kiểm tra riêng TCG khi cần chứng nhận đường giả lập. |
| Linux x86_64 | [CI Ubuntu](https://github.com/OrgGem/mini-pod/actions/runs/48483349821) đạt. Tại `9985877`, [benchmark QEMU/KVM](benchmarks/phase6-linux-x86_64-kvm.md) đạt trên GitHub-hosted Ubuntu 24.04. | Đo lại trên cùng cấu hình khi đánh giá hồi quy. |
| Linux ARM64 | N0 còn mở theo mục 8. | Đo baseline cùng host trước N1-K. |

Lệnh benchmark Windows dùng harness Phase 6 ở cuối mục 8 với biến môi trường `MINIPOD_REQUIRE_QEMU_TESTS=1`. SHA-256 của manifest x86_64 là `8d97fd6c0122d26782aa22bb124633182de46602f1c194bd353bfc7e0d52d0ba`.

Chạy lại Linux bằng `gh workflow run linux-kvm-benchmark.yml --ref main`. Workflow tạo bundle dev và ảnh OCI trên runner, yêu cầu tăng tốc phần cứng cho cả VM thường và VM chạy Podman, kiểm tra từng session dùng KVM rồi lưu báo cáo và manifest. [Lượt đo 10/12/2026](https://github.com/OrgGem/mini-pod/actions/runs/48484483943) dùng QEMU 8.2.2 trên Intel Xeon 6975P-C, SHA-256 manifest `18b352736662d993d9d9bb4d80e7ec9c09d84753736a4177fda3c76d3a1e1d1c`. Mỗi chỉ số có 3 mẫu. Phần cứng runner có thể thay đổi giữa các lượt.

**Mốc review ngày 04/12/2026.** Đã đối chiếu [Mini-pod](https://github.com/OrgGem/mini-pod/tree/8cb9eeb5a8ce47c53990a8e1888a5ab5c13f3c66) và [Kido](https://github.com/kido-sh/kido/tree/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1). Chưa có log native boot, benchmark ARM64, kiểm toán đầy đủ mã unsafe hoặc quyết định thông qua BRD mới.

## 1. Kết luận review

Giá trị đầu tiên cần chứng minh là một người dùng thường trên Linux ARM64 hoặc Apple Silicon có thể chạy workload Linux hiện tại bằng SDK Mini-pod, từ bundle đã ký, với máy không cài QEMU. Chọn cách tích hợp có chọn lọc. Mini-pod sở hữu daemon, lifecycle, policy, agent, Podman relay và giao diện client. Kido là nguồn tham chiếu cho thiết bị và boot. Phát hành độc lập theo từng backend đã đạt nghiệm thu. QEMU tiếp tục là mặc định cho cấu hình hiện hữu.

| Mức | Phát hiện ảnh hưởng tới quyết định | Điều chỉnh kế hoạch |
| --- | --- | --- |
| Chặn thay đổi hợp đồng | BRD v2.1 chốt QEMU-first cho MVP, hoãn native macOS, snapshot ngoài và live mount. Có tag hoặc có mã cho Phase 7 chưa đủ chứng minh mọi gate trên mọi host. | Đối chiếu sign-off của 7 phase MVP. Ghi rõ host/gate còn thiếu. Chủ dự án duyệt phạm vi hậu MVP và sửa BRD trước thay đổi kiểu lõi, mặc định hay cam kết hỗ trợ. Các mốc N dưới đây là lộ trình riêng. [BRD](../BRD.md) · [Bằng chứng RC](release-candidate-v0.1.0.md) |
| Chặn port KVM | Crate upstream nhắm KidoDarwin trên Linux aarch64. Hàm nạp Image trả lỗi với `text_offset` khác 0. Đường dựng máy tạo `VirtioNet`. Tên module ARM, PCI hay FDT chưa chứng minh Linux bundle chạy được. | Kiểm tra header và cấu hình kernel thật, boot đến tiny-init với block/RNG/console tối thiểu và bỏ NIC ngay ở cấu hình thiết bị. [Manifest KVM](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm-linux/Cargo.toml) · [Boot](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm-linux/src/boot.rs) · [Dựng máy](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm-linux/src/main.rs) |
| Chặn tiêu chí “không cần QEMU” | Agent mở thiết bị serial có tên hoặc `/dev/vport0p1`. Manifest hiện hành là codec theo dòng, có role `BaseRootfsQcow2`. Chỉ thay executable QEMU sẽ bỏ sót đường mở IPC và bước chuẩn bị đĩa. | Spike phải boot, bắt tay và thực thi một lệnh từ ổ riêng trên host thiếu cả `qemu-system-*` lẫn `qemu-img`. Cho phép tạo artifact trên máy build. [Agent](../guest/sandbox-agent/src/main.rs) · [Manifest](../crates/sandbox-image/src/manifest.rs) |
| Cao | Helper Apple có `VZLinuxBootLoader`, nhánh NAT và lệnh save/restore. Mỗi API có điều kiện riêng về OS, cấu hình và thiết bị. | Dùng helper nhỏ với API công khai, thử Linux và virtio socket trên Mac thật. Xét save/restore riêng sau khi Linux đạt parity. [Helper Kido](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm/kido-vmm.m) · [VZVirtioSocketDevice](https://developer.apple.com/documentation/virtualization/vzvirtiosocketdevice) |
| Cao | `VmRuntimePort`, `VmSessionPort`, `DiskOverlayPort` và hook journal trước handshake đã có. `SandboxSpec` là Rust struct có trường công khai, SDK có wire codec riêng. Thêm trường dù có mặc định trên wire vẫn ảnh hưởng code dùng struct literal. | Hoãn registry, crate chung và kiểu công khai. Thử backend được chọn ở composition root trước. Dùng fixture client cũ trước khi chốt extension trên wire. [Ports](../crates/sandbox-runtime/src/ports.rs) · [Domain](../crates/sandbox-core/src/lifecycle.rs) · [Wire](../crates/sandbox-client/src/wire.rs) |
| Cao | Sơ đồ pool đặt admission sau checkout/restore. Lệnh tạo golden snapshot từ sandbox tùy ý mâu thuẫn điều kiện template sạch. | Reserve trước mọi cấp phát, kể cả pool nhàn rỗi. Chỉ pipeline dựng template sạch có quyền xuất golden snapshot. |
| Quyết định sản phẩm | Thang điểm khả thi, độ trễ đích và phiên bản v0.2–v0.5 trong bản nháp chưa có số liệu trên host đích. | Dùng kết quả theo host, bundle, workload và ngân sách để quyết định phát hành. Giữ Darwin, VirtIO-FS và GPU thành các quyết định đầu tư độc lập. |

## 2. Phạm vi hỗ trợ và lựa chọn backend

| Host | Đường chạy Linux hiện tại để đối chứng | Ứng viên hậu MVP | Điều kiện sử dụng |
| --- | --- | --- | --- |
| Linux ARM64 | QEMU KVM hoặc TCG | Worker Rust dùng KVM, guest ARM64 | Người dùng chạy daemon mở được `/dev/kvm`, có các capability cần cho VM và transport |
| macOS Apple Silicon | QEMU HVF hoặc TCG | Helper dùng Virtualization.framework, guest ARM64 | Phiên bản macOS, entitlement và chữ ký thực tế đạt bài kiểm tra cài sạch |
| Linux x86_64, macOS Intel, Windows x64 | QEMU với KVM, HVF, WHPX tương ứng hoặc TCG | Duy trì QEMU | Kiểm thử hồi quy theo backend/accelerator được công bố |
| Windows ARM64 | Ngoài phạm vi BRD | Hoãn | Cần quyết định sản phẩm riêng |

Darwin ARM64 là hướng nghiên cứu riêng trên hai host ARM64. Việc chạy Linux trên VZ hoặc KVM không xác nhận quyền phân phối guest Darwin, khả năng chạy binary macOS hay khả năng chạy Podman. Nếu mục tiêu thu hẹp thành Linux trên server, tại N1 có thể so chi phí duy trì thiết bị Kido với dùng QEMU hiện hành hoặc đánh giá Firecracker/Cloud Hypervisor trước khi nhận trách nhiệm bảo trì một VMM.

**Quy tắc chọn.** Cấu hình cũ đi QEMU. Backend được chỉ định phải đáp ứng guest OS/arch, transport, bundle, isolation, acceleration và mức enforcement mà yêu cầu đòi hỏi. `SoftwareOnly` chỉ chọn đường giả lập, `Required` cần tăng tốc thực, `Preferred` cho phép TCG theo BRD. Với `VmRequired`, mọi ứng viên phải tạo VM. Backend đích danh thiếu điều kiện trả lỗi cụ thể. Nếu sau này duyệt `Auto`, chỉ chọn ứng viên đã chứng nhận trước cấp phát. Lỗi chữ ký, lỗi policy, recovery chưa xong hoặc boot đã tạo tài nguyên phải trả lỗi và thu hồi. Không thử lại âm thầm bằng backend khác. Trên Windows, báo rõ lỗi chính sách chặn binary.

## 3. Thiết kế tích hợp

| Thành phần sở hữu | Thay đổi nhỏ nhất cần làm |
| --- | --- |
| `sandboxd` | Nối cặp adapter ảnh và VMM cho backend đã chọn. Probe trên chính tài khoản chạy daemon. Ghi backend thực, phiên bản worker, transport và lý do từ chối vào chẩn đoán. Cấp phát mỗi VM một tiến trình riêng. |
| `sandbox-runtime` | Giữ `RuntimeManager`, TTL, admission, warm pool, journal, copy và host egress proxy. Dùng `VmBootOutcome` cho session, token và khả năng enforcement thực. Gắn backend, guest arch, bundle digest và policy vào khóa tái sử dụng VM. |
| `sandbox-vmm` và adapter native | Giữ driver QEMU ở vị trí hiện có. Thử KVM worker và VZ helper sau các port hiện hành. Chỉ tách crate khi cần build theo nền tảng hoặc có logic dùng chung thực tế. Adapter sở hữu hypervisor, thiết bị, kênh guest và việc dừng worker. |
| `sandbox-image` | Sở hữu verify, install, prepare/remove và pin bundle trong khi VM dùng nó. Trả tài nguyên phù hợp backend cùng arch, kernel/initrd/cmdline, dung lượng logic, số byte host đã cấp và guard. Mỗi artifact ghi có chủ sở hữu để reconciler thu hồi. |
| `sandbox-protocol`, tiny-init, agent | Giữ framing, version, credit, control lane, deadline và output budget. Đặt code mở thiết bị/socket ở adapter và guest entrypoint. Kiểm tra cả hai chiều của luồng điều khiển, exec, copy và tunnel. |
| Client, CLI, MCP và Docker adapter | Duy trì request cũ và phạm vi Docker API hiện hữu. Tại N2 quyết định cách opt-in cho daemon. Tại N4 mới đề xuất tùy chọn theo request và truy vấn khả năng nếu có nhu cầu. Client cũ kết nối daemon mới phải giữ mặc định cũ. Client mới gặp daemon cũ phải báo rõ khi yêu cầu native. |

**Hai đường IPC.** Daemon khởi động worker đã xác minh bằng handle/FD riêng. Kênh điều khiển worker tối thiểu cần thương lượng version, báo ready/lỗi và shutdown có deadline. Daemon giữ quyền terminate, xác minh process đã thoát và thu hồi ngay cả khi worker treo. Giới hạn kích thước frame, descriptor được thừa kế và thời gian chờ. Kênh tới guest chạy `sandbox-protocol`. KVM thử virtio-console tương thích agent hoặc vsock sau khi probe quyền và driver. VZ thử virtio socket với endpoint tương ứng trong agent. Ràng buộc mỗi kết nối với đúng VM/phiên, thử hai VM đồng thời, từ chối phiên cũ và user OS khác. Kênh console log có giới hạn riêng. Giữ endpoint local theo BRD, Unix dir/socket `0700/0600`, pipe Windows DACL đúng SID, TCP quản trị chỉ khi cấu hình mTLS.

**Journal và tài nguyên.** Reserve trước prepare/checkout/restore. Ghi ý định và đường dẫn trước tạo file, giữ worker trước khi cho chạy guest đến khi ghi bền backend cùng `(pid, start_token)`. Tránh cửa sổ crash giữa spawn và ghi PID bằng cơ chế ràng buộc lifetime/handshake đã kiểm thử. Giữ semantics Job Object và danh sách handle trên Windows. Trong recovery, record đời cũ đã biết được đọc theo schema QEMU cũ. Với record lạ hoặc hỏng, giữ bằng chứng, tiếp tục xử lý record khác và báo phần cần xử lý. Xác minh process identity trước khi kill, retry xóa file với backoff, phân biệt `ProcessExited` và `AllResourcesCleaned`. Giữ reservation cho tài nguyên còn sống hoặc còn chiếm đĩa. Đo riêng guest RAM/vCPU/virtual disk với host RSS/CPU/allocated bytes. Ghi `HardLimit`, `BestEffort` hoặc `Unsupported` từ cơ chế thực thi thực tế, kể cả khi cgroup thiếu delegation. [Runtime ports](../crates/sandbox-runtime/src/ports.rs) · [Trạng thái enforcement](status.md)

**Đĩa và chuỗi tin cậy.** Giữ reader/writer v1 cho QEMU. Nếu raw là cần thiết, đặc tả format mới với role, size, digest, guest/arch, boot metadata, protocol và các cặp backend đã kiểm thử. Chọn encoding canonical và ký chính xác các byte manifest. Reader cũ phải từ chối version mới rõ ràng. Giữ bộ v1 cài song song để rollback. Xác minh Ed25519 từ khóa tin cậy và SHA-256 mọi thành phần, kể cả helper, trước atomic install. Ghi nhận khoảng cách giữa khóa cấu hình hiện tại và khóa production yêu cầu trong BRD. Base bất biến, mỗi VM dùng private writable layer. Bắt đầu với raw copy nếu đủ ngân sách, sau đó đo layered CoW trên KVM hoặc clone trên APFS. Reserve cho trường hợp layer tăng trưởng, tính staging, cache, journal và GC. Thử đầy đĩa giữa copy/clone, crash giữa swap, hai VM ghi cùng offset và cập nhật bundle khi VM còn chạy. [Adapter ảnh hiện hành](../crates/sandbox-image/src/adapter.rs) · [Manifest v1](../crates/sandbox-image/src/manifest.rs)

**Mạng và containment.** Native Linux guest dùng block, RNG, console, transport và các thành phần CPU/RAM/IRQ cần cho boot. Loại NIC/NAT, GPU, display và mount host khỏi cấu hình P0. Worker chỉ nhận tài nguyên riêng của VM, chạy không nâng quyền với giới hạn OS phù hợp. `Isolated` không có tunnel ra Internet. `InternetOnly` và `DomainAllowList` đi qua proxy trên host, resolve, lọc IPv4/IPv6 kể cả mapped, connect đúng IP đã duyệt và kiểm lại từng redirect. Chặn đường vòng DNS/UDP/QUIC. `Unrestricted` phải được yêu cầu rõ và báo capability tương ứng. Guest chỉ truy cập Podman qua Unix socket. Kiểm tra ánh xạ cổng, giới hạn bind mount và đường Ryuk ở biên Docker. [Chính sách hiện hành](../crates/sandbox-core/src/policy.rs) · [Kiến trúc](architecture.md)

## 4. Lộ trình thực hiện và bằng chứng nghiệm thu

Chủ sở hữu trong bảng là vai trò đề xuất. Mỗi mốc chỉ đóng khi ghi được commit, host/OS, digest bundle/worker, lệnh tái lập, kết quả và vị trí log. Với KVM và VZ, giữ kết quả riêng. Chỉ mở triển khai hậu MVP sau khi sign-off MVP và phạm vi BRD tương ứng được xác nhận.

| Mốc | Chủ trì và phụ thuộc | Việc làm và bằng chứng để đóng |
| --- | --- | --- |
| [ ] N0 · Baseline và quyền sử dụng | Runtime + release | Đối chiếu BRD và các gate còn mở theo host. Kiểm kê license từng file dự kiến lấy, dependency, unsafe/FFI, thiết bị cần giữ, owner theo dõi upstream và quy trình vá. Kiểm tra runner KVM/VZ tài khoản thường, kernel Image, initrd, driver guest, raw base, chữ ký và quyền thiết bị. Lưu kết quả cold/warm/container-ready của **QEMU trên cùng host** và fixture tương thích client/journal/bundle v1. |
| [ ] N1-K · Linux ARM64 | VMM + guest, sau N0 | Spike tách biệt dùng KVM, RAM/vCPU, GIC/FDT, boot args, block/RNG và transport. Boot bundle thử nghiệm đã ký đến tiny-init, handshake, exec trả stdout/exit, ghi đĩa riêng, destroy và kiểm tra PID/file. Lưu log khi thiếu quyền KVM, thiếu thiết bị transport, hoặc kernel không phù hợp. |
| [ ] N1-V · Apple Silicon | VMM + guest, sau N0 | Build helper nhỏ với entitlement virtualization, xác minh chữ ký, boot Linux kernel/initrd bằng API công khai, gắn raw disk và bắt tay qua virtio socket. Dùng cùng smoke test, bao gồm host không cài QEMU, người dùng thường và helper bị dừng giữa boot. Ghi phiên bản macOS tối thiểu đã thử. |
| [ ] N2 · Tích hợp một backend | Runtime + image, khi nhánh N1 tương ứng đạt | Nối adapter ở daemon sau cấu hình opt-in, thực hiện journal/migration, reserve, khóa pool, shutdown, copy, egress và rollback. Tái dùng bộ contract bên dưới cho QEMU và native. Nếu cần đổi core hoặc wire, duyệt BRD và chiến lược versioning trước. |
| [ ] N3 · Parity và ranh giới tin cậy | Runtime + security, sau N2 | Chạy 7 gate BRD trên tuple đã công bố, kể cả lỗi giữa các bước cấp phát, hai user OS, thực thi vượt hạn mức và Testcontainers/Ryuk. So output SDK/CLI/MCP và Docker với fixture QEMU. Ghi từng kết quả pass/fail/deferred theo BRD. |
| [ ] N4 · Phát hành opt-in | Release, sau N3 trên từng host | Build CI năm host, kiểm thử VM thật trên runner ARM64, ký helper/artifact, tạo SBOM và gói đúng kiến trúc. Thử nâng cấp, cài sạch và quay lại QEMU. Canary qua prerelease trước stable. Mở riêng từng backend đã đạt, giữ mặc định QEMU. |
| [ ] N5 · Golden snapshot rồi fork | Runtime + image, sau N4 và phê duyệt riêng | Chứng minh restore một VM từ template sạch trên một backend, kiểm tra fail-closed và tính nhất quán. Sau đó fork hai VM, kiểm tra độc lập khi ghi và audit resource/GC. VZ phải probe save/restore với **đúng cấu hình thiết bị** và OS trước khi thêm vào ma trận. |
| [ ] N6 · Pool | Runtime, sau N5 | So warm-only với warm + snapshot theo cùng ngân sách. Chỉ thử pre-created KVM slots/hot-set khi profiling chỉ ra nút thắt. Đóng nếu đạt lợi ích mật độ hoặc độ trễ lặp lại được, giữ giới hạn tải, eviction và thu hồi. |
| [ ] N7 · Darwin guest | Guest + release, sau N4 và quyết định phạm vi riêng | Audit quyền phân phối kernel, thư viện và bundle. Port supervisor, transport, copy, deadline, output cap, network và cleanup. Chạy tập binary ARM64 được nêu tên trên từng backend. Công bố phạm vi exec/copy/SDK/MCP theo kết quả. Không cam kết Docker, Xcode, GUI hay tương thích macOS tổng quát. |
| [ ] N8 · VirtIO-FS hoặc GPU | Owner tính năng, sau N4 và nhu cầu workload đã đo | Hai quyết định độc lập. Với FS, thử read-only trước, kiểm tra traversal, symlink/hardlink, reparse point, TOCTOU và quyền host trước write opt-in. Với GPU, kiểm tra driver, giới hạn bộ nhớ và thu hồi khi worker chết. Đóng gói riêng theo khả năng host. |

**Quyết định dừng tại N1.** Nếu host cần quyền vượt mô hình hỗ trợ, guest chỉ bắt tay qua IP/NAT, hoặc phải gọi công cụ QEMU khi chạy native, đánh dấu nhánh đó bị chặn và giữ QEMU cho host đó. Nếu boot thành công nhưng chi phí bảo trì thiết bị vượt lợi ích đo được, lưu kết quả spike rồi dừng trước refactor dùng chung. Một backend đạt có thể tiếp tục dù backend kia còn bị chặn.

**Kỷ luật repo.** Mỗi task triển khai có test cho logic mới, chạy `cargo check --all-targets`, kiểm tra diff, commit và push theo task. Ở cổng chốt phase, chạy `cargo test --workspace` và live acceptance, sửa lỗi tới khi xanh, review tổng hợp bằng Ponytail Review, Clean Architecture và Kent Beck, chạy lại sau chỉnh sửa rồi commit/push sign-off. Runner thiếu hypervisor ghi “chưa chạy” cho live gate. [Quy trình dự án](../AGENTS.md)

## 5. Ma trận kiểm thử và tiêu chuẩn phát hành

Một bộ contract chạy qua entrypoint thật của client/daemon. QEMU làm đối chứng, từng native backend phải đạt trên Linux guest. Mock dùng cho nhánh lỗi xác định được, runner hypervisor thật cung cấp bằng chứng cho boot, containment, I/O và cleanup.

| Gate | Bài kiểm tra và điều kiện đạt |
| --- | --- |
| 1 · Khởi động | Báo riêng cold boot, warm checkout, snapshot restore và container-ready. Snapshot ghi deferred trước N5. Đánh dấu mốc agent handshake và first exec để so cùng định nghĩa. |
| 2 · Quá tải | Tăng concurrency 1, 4, 8, 16, 32 trong sức chứa host, sau đó yêu cầu vượt admission. Queue hoặc từ chối có kiểm soát, tổng ngân sách host được bảo toàn. Kiểm tra cạnh tranh giữa spawn, renew, destroy và pool refill. |
| 3 · Recovery | Kill daemon/worker ở prepare, trước/sau spawn, handshake và destroy. Khởi động lại với record cũ, PID bị tái sử dụng và file tạm đang bận. Process lạ an toàn, retry hữu hạn mỗi vòng, không còn worker/overlay/forward mồ côi sau reconciliation. Destroy lặp lại trả đúng trạng thái. |
| 4 · IPC | User thứ hai không mở được endpoint điều khiển hoặc ghép kênh của VM khác. Thử handshake sai version, timeout, stale session, frame quá cỡ và half-close. Control/cancel đến được khi data lane hết credit. |
| 5 · Mạng và copy | Isolated thiếu NIC và egress, allowlist/proxy chặn địa chỉ nội bộ, IPv6 mapped và rebinding cả qua redirect. Archive xấu gồm đường dẫn tuyệt đối, `..`, link và junction bị từ chối, workspace hợp lệ copy hai chiều đúng nội dung. |
| 6 · Container | Testcontainers tạo container qua Podman, đợi readiness, nối host port, đọc log, exec/attach và half-close, dọn container, forward và Ryuk. Kiểm tra bind mount và socket được cấp đúng phạm vi. |
| 7 · Tác vụ vượt hạn mức | Hết TTL, deadline, cancellation hoặc tràn stdout/stderr dừng cả cây tiến trình. Ghi tràn đĩa không vượt cam kết enforcement. Luồng stdin/stdout/stderr giữ backpressure. Đo dung lượng thực và xác nhận thu hồi file tạm. |

**Cách đo.** Trên cùng máy, dùng cùng payload kernel/rootfs/agent, vCPU, RAM, workload, cache state và policy. Ghi format đĩa, hypervisor, OS, page size, CPU và digest. Đo từ nhận spawn tới lease/agent-ready, từ yêu cầu container tới kết nối host port thành công, từ destroy đến cleanup hoàn tất. Lưu mẫu thô, số lần chạy, lỗi, P50/P95/P99 khi đủ mẫu, throughput copy/exec, CPU, RSS, allocated bytes và số tài nguyên sót. Trên Linux thêm PSS và tổng cgroup khi có, tránh cộng trùng RAM chia sẻ. Baseline lịch sử WHPX chỉ có ba mẫu mỗi case, median cold spawn 2.092,41 ms và warm checkout 3,50 ms. Các mốc dưới 20 ms warm, 500 ms restore hoặc 300 ms fork trong bản nháp chỉ là giả thuyết để đo. Chốt ngưỡng regression trước khi chạy N3 trên từng host. [Benchmark Phase 6](benchmarks/phase6-windows-x86_64.md)

**Phân phối và rollback.** Giữ gói npm chính cùng năm gói nền tảng. Đưa worker vào gói Linux ARM64 hoặc Darwin ARM64 tương ứng, ghim worker–daemon–bundle theo compatibility đã test. Xác minh chữ ký, provenance, SBOM, digest và entitlement của artifact sau đóng gói. Cài từ tarball trên máy sạch, chạy QEMU với bundle cũ và native với bundle tương ứng. Canary có lỗi policy, cleanup hoặc regression vượt ngưỡng thì ngừng chọn native cho lease mới, drain/destroy lease hiện hữu bằng backend gốc và đối soát journal trước downgrade. Chỉ rollback daemon về bản hiểu các record còn trên đĩa. Kiểm tra registry và GitHub Release độc lập. Các nhãn v0.2.x (Linux native), v0.3.x (snapshot/pool), v0.4.x (Darwin) và v0.5.x (tùy chọn) là mốc thảo luận. [Quy trình npm](npm-release.md)

## 6. Hợp đồng snapshot và fork sau MVP

1. **Nguồn template.** Pipeline riêng boot bundle đã xác minh, khởi tạo agent/Podman ở trạng thái sạch, quiesce, flush disk, đóng stream, ngắt mạng và xác nhận chưa nhận workload, workspace hay credential. Chỉ pipeline này được phát hành template. Nếu chưa chứng minh được trạng thái sạch, hủy template.
2. **Tính nhất quán.** Chốt cùng một thế hệ RAM, vCPU, IRQ/GIC, queue thiết bị, disk và trạng thái agent. Ghi manifest ký chứa digest từng phần. Khóa tương thích gồm backend/build, worker digest, host OS/hypervisor/CPU features/page size, guest arch, kernel/initrd/base/agent digest, protocol, vCPU/RAM, device layout và security profile. Metadata không khớp hoặc thiếu state thì từ chối restore. QEMU không dùng savevm/loadvm xuyên overlay.
3. **Restore có cách ly.** Reserve và gắn containment/policy host trước khi vCPU tiếp tục chạy. Pin base và snapshot, tạo RAM/đĩa ghi riêng, restore trong trạng thái chưa tiếp nhận công việc. Qua kênh bootstrap, cấp identity/session mới, reseed entropy từ host, đồng bộ clock, làm mới khóa/token liên quan và xác minh handshake. Chỉ sau đó mở egress được phép và cấp secret của workload.
4. **Nghiệm thu.** Hai fork ghi cùng page/block và nhận dữ liệu khác nhau, base vẫn nguyên digest. Kiểm tra session cũ bị từ chối, ID/nonce mới, lỗi restore giữa chừng, đồng thời restore/GC, hết dung lượng và thu hồi sau crash. Giữ pin đến lúc hết reader, GC theo quota có audit. Đo restore riêng với fork và so mật độ vật lý với warm pool trước khi duyệt N6. [Snapshot Kido](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm-linux/src/snapshot.rs) · [Disk CoW Kido](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/vmm-linux/src/virtio/cow.rs)

## 7. Biên bản để tiếp tục

| Quyết định còn mở | Ai chốt | Bằng chứng cần gắn vào checkpoint |
| --- | --- | --- |
| Cho mở lộ trình hậu MVP và dùng runner nào trước? | Chủ dự án + release | Sign-off MVP, phạm vi BRD, host/OS, quyền tài khoản, kết quả probe và baseline QEMU trên host đó |
| File Kido nào được port và ai duy trì? | Maintainer VMM + phụ trách license | Bảng file/SHA/giấy phép/chỉnh sửa, dependency và unsafe boundary đã review. Workspace Mini-pod khai báo MIT, upstream Kido có Apache-2.0. Khi phân phối phần dẫn xuất, giữ license, attribution, đánh dấu thay đổi và xử lý NOTICE nếu áp dụng. Audit riêng guest Darwin, kernel, thư viện và binary phân phối. [License Kido](https://github.com/kido-sh/kido/blob/f7e7d4ec583e4b539569e0d9e88b90b71c05d3c1/LICENSE) · [Apache 2.0 §4](https://www.apache.org/licenses/LICENSE-2.0#redistribution) |
| Có đủ bằng chứng để nối backend vào daemon? | Maintainer guest + runtime | Log N1 có digest, boot đến agent, đúng transport/quyền, stdout/exit, private disk, teardown và kết quả khi thiếu capability |
| Có nên chuyển mặc định sang Auto hoặc mở nhánh tính năng sau? | Chủ dự án | Ma trận N3/N4, benchmark cùng host, chi phí duy trì patch, rollback đã diễn tập và quyết định riêng cho từng capability |

## 8. Nhật ký triển khai N0 ngày 04/12/2026

**N0 đang mở.** Đã xác nhận bảy commit sign-off nằm trong lịch sử của main. Theo thứ tự Phase 1–7, các commit là `4de055c`, `6554e43`, `ea504c6`, `4db9b63`, `e31caaf`, `b572c94`, `009d316`. RC ghi nhận đủ bảy gate trong phạm vi các fixture đã mô tả. Bằng chứng boot guest aarch64 trước đây dùng QEMU TCG. Chưa có bộ bảy gate trên native KVM hay VZ. [Phạm vi từng host tại RC](release-candidate-v0.1.0.md)

| Hạng mục N0 | Kết quả tái lập |
| --- | --- |
| Runner | Máy làm việc Windows x64, Docker engine x86_64. API runner của repo trả về 0 self-hosted runner. Workflow thủ công tại `cc1149c` thử cả hai hosted runner bằng tài khoản thường. Ubuntu 24.04 ARM thiếu `/dev/kvm` khi mở read/write. macOS 15 ARM trả về `VZVirtualMachine.isSupported = false`. Hai job trả exit khác 0 đúng với kết quả probe. [Log hai runner](https://github.com/OrgGem/mini-pod/actions/runs/47278112066) |
| Bundle v1 | Trên Windows đã xác minh chữ ký Ed25519 của byte manifest bằng `.cache/keys/dev-bundle.pub` và kiểm tra size/SHA-256 của đủ 5 entry. SHA-256 manifest là `3f99c606c0a4e7514a557c48bb62f010e77cb243f56a23ba4e96a42fc30cce3c`. Đây là fixture ký bằng khóa dev. [Manifest, pin phiên bản và digest từng entry](../crates/sandbox-image/tests/fixtures/aarch64-manifest.v1) |
| Kernel và initrd | `kernel/vmlinuz-virt` là gzip. Sau giải nén, Image dài 34.406.400 byte, SHA-256 `4f5b3afb7439ea96f5c1950b35dee7c919ccc92dadee9df8acb41c9ef48a135e`, magic tại offset 56 là `41524d64`, little-endian u64 tại offset 8 bằng 0. Dùng Image giải nén phía build khi thử loader. CPIO có module virtio-blk và virtio-mmio, chưa xác nhận driver PCI, console hoặc vsock hoạt động trên máy native. |
| Raw disk | Từ rootfs đúng digest trong manifest, chạy `qemu-img convert -f qcow2 -O raw base.qcow2 base.raw` và `qemu-img compare -f qcow2 -F raw base.qcow2 base.raw`. Ảnh khớp nội dung trên cả máy Windows và trong Linux container. Raw dài 268.435.456 byte, SHA-256 `4716c270e18aa224cabe6cdd774faa015c60e2166bf9a593167a5159d4858255`. Ảnh dẫn xuất chưa có role/chữ ký riêng để phân phối. |
| Compatibility | Commit `26fbe68` ghim ba đầu vào v0.1.4 cho request Spawn cũ, journal v1 đang active và manifest ARM64. `cargo test --locked -p sandbox-image -p sandbox-runtime -p sandbox-client --lib accepts_v014` chạy 3 test đạt trên Windows x64. |
| Build upstream | Tại đúng SHA Kido ở đầu tài liệu, `cargo check --locked --manifest-path vmm-linux/Cargo.toml --target aarch64-unknown-linux-gnu` đạt bằng rustc 1.100.0. Đây là cross-check trước bước link và boot. |

**Kiểm kê mã ứng viên.** Các đường dẫn Rust dưới đây tính từ `vmm-linux/src/` tại SHA đã ghim. License gốc của Kido và metadata crate khai báo Apache-2.0. Chưa nhập file upstream vào Mini-pod. Trước khi port, maintainer VMM phải ghi SHA, file, phần sửa, license/NOTICE liên quan trong từng patch. Khi cập nhật upstream, review lại diff thiết bị và vùng unsafe rồi chạy lại contract trên runner thật.

| File ứng viên | Phạm vi đánh giá trước khi nhận mã |
| --- | --- |
| `boot.rs`, `kvm.rs`, `irq.rs` | Kiểm tra layout Image/initrd/FDT, đăng ký guest memory, lifetime FD/vCPU, ioctl và GIC. |
| `memory.rs`, `mmio.rs`, `pci.rs` | Kiểm tra ownership của mmap, Send/Sync, khoảng địa chỉ và kích thước vùng. Loại đường snapshot khỏi spike boot. |
| `virtio/pci.rs`, `virtio/queue.rs`, `virtio/blk.rs`, `virtio/rng.rs` | Review descriptor, giới hạn I/O và phạm vi private disk. Xác minh driver guest khớp transport thiết bị. |
| `pl011.rs`, `pl031.rs`, `main.rs` | Chọn console/RTC nếu kernel cần. Dựng cấu hình thiết bị tối thiểu riêng, loại nhánh net/fs/metal. |
| `vmm/kido-vmm.m` (từ root Kido) | Tham khảo cấu hình Linux boot. Helper VZ cần kiểm tra lifetime callback, chữ ký, entitlement, virtio socket và shutdown trên Mac. |

Metadata dependency trực tiếp đã đối chiếu bằng `cargo metadata --locked --format-version 1 --filter-platform aarch64-unknown-linux-gnu --manifest-path vmm-linux/Cargo.toml`: `libc 0.2.191` (MIT OR Apache-2.0), `vm-fdt 0.3.0` (Apache-2.0 OR BSD-3-Clause), `kvm-bindings 0.14.2` (Apache-2.0), `kvm-ioctls 0.25.1` (Apache-2.0 OR MIT), `smoltcp 0.14.0` (0BSD, đường mạng upstream). Kiểm toán từng patch unsafe/FFI và SBOM phân phối vẫn mở.

**Điểm tiếp tục cho N1-K.** Cần runner Linux ARM64 có KVM để thực hiện phần còn lại của N0. Trên host đạt probe, chuẩn bị bundle aarch64, public key và fixture echo-http đúng đường dẫn của Phase 6. Chạy `MINIPOD_REQUIRE_QEMU_TESTS=1 cargo test --locked -p sandbox-vmm --test phase6_warm_pool_and_bench_e2e e2e_separated_four_metric_benchmark_cold_warm_snapshot_container_ready -- --nocapture`, lưu accelerator thực, OS, digest và số liệu cold/warm/container-ready. Chỉ sau baseline cùng host mới mở spike boot/handshake N1 tương ứng. [Harness Phase 6](../crates/sandbox-vmm/tests/phase6_warm_pool_and_bench_e2e.rs)
