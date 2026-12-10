# Đồng bộ CLI, TUI và Desktop trên Windows và Linux

| Mốc | Phạm vi và điều kiện nghiệm thu |
| --- | --- |
| P0.1 | Xem accelerator thực, ngân sách, mạng, TTL còn lại và enforcement từ daemon cho cả sandbox đã tồn tại trước khi mở giao diện. Kiểm tra codec, lease hết hạn và lệnh inspect. |
| P0.2 | Dùng chung parser spawn, giữ preset, bổ sung Doctor, tùy chỉnh tài nguyên, copy hai chiều và Docker endpoint. Chọn file/thư mục trên Desktop. |
| P1 | Dùng chung code chạy container và chuyển cổng, nạp TAR, build, Compose up/ps/logs/down. Xác nhận trước khi gỡ stack, giữ volume. |
| Kiểm chứng | Kiểm tra Windows và Linux, build riêng Desktop, thử lỗi đầu vào và kiểm tra đầu cuối với daemon. Ghi rõ các bài chưa chạy. |

Giữ CLI cho tự động hóa, TUI cho thao tác bằng phím và Desktop cho biểu mẫu. Thay đổi phiên bản và phát hành là bước riêng sau nghiệm thu.

## Cách sử dụng trên bản build từ mã nguồn

Dùng `sandboxd` và client cùng phiên bản. Daemon cũ chưa hiểu yêu cầu `Inspect`. Lệnh này trả JSON với `id`, `accelerator`, `spec` và `capabilities`. `spec.lease_ttl` là thời gian còn lại tại thời điểm truy vấn. `spec.acceleration` là chính sách yêu cầu. `accelerator` là giá trị driver báo về, có thể là `null` nếu chưa xác định.

- **TUI** — chạy `sandbox-cli tui`, nhấn `a`, chọn bằng ↑/↓ rồi Enter. Enter chuyển trường, Esc hủy. Chọn sandbox trước khi thao tác với guest.
- **Desktop** — bấm **Doctor** để kiểm tra daemon hoặc mở mũi tên cạnh **Doctor** để chọn tác vụ. Dùng **Browse…** cho đường dẫn host. Sau khi bật Docker, chọn **Copy Docker endpoint** để chép URI. Xem kết quả trong khung output.
- **CLI** — đặt `--json` và `--endpoint` trước lệnh. Các ví dụ dưới đây dùng ID minh họa `sb-1`. Lệnh chạy container cần image đã có trong guest.

```sh
sandbox-cli doctor
sandbox-cli list
sandbox-cli inspect sb-1
sandbox-cli copy-in sb-1 ./src /workspace
sandbox-cli copy-out sb-1 /workspace/out ./out
sandbox-cli docker-endpoint sb-1
sandbox-cli image-load sb-1 ./web.tar
sandbox-cli build sb-1 ./web -t web:local
sandbox-cli container sb-1 run -- --name web -p 8080:80 web:local
sandbox-cli --json container sb-1 list
sandbox-cli container sb-1 logs web
sandbox-cli container sb-1 stop web
sandbox-cli container sb-1 start web
sandbox-cli container sb-1 rm --force web
sandbox-cli compose sb-1 up -f compose.yaml
sandbox-cli compose sb-1 ps -f compose.yaml
sandbox-cli compose sb-1 logs -f compose.yaml
sandbox-cli compose sb-1 down -f compose.yaml
```

## Phạm vi đã triển khai

| Tác vụ | Hành vi chung | Khác biệt giao diện |
| --- | --- | --- |
| Tạo VM | Dùng chung parser, mặc định mạng cô lập. Cho phép đặt vCPU, RAM, đĩa, hạn mức host, TTL, tăng tốc và mạng | TUI và Desktop giữ preset, tự chọn VM mới khi tạo tùy chỉnh |
| Container | Chạy, liệt kê cổng, logs, start, stop và remove. Các thao tác đổi trạng thái qua Docker adapter để daemon cập nhật cổng | CLI yêu cầu `rm --force`. TUI và Desktop yêu cầu xác nhận |
| Image | Nạp TAR, build theo context, tag và Dockerfile | CLI có thêm build args, target, no-cache và xuất TAR |
| Compose | Up, ps, logs, down theo file | Biểu mẫu dùng tên project mặc định, logs 100 dòng, xác nhận trước khi down và giữ volume |

Mã dùng chung nằm ở `crates/sandbox-console`. Daemon vẫn quyết định admission, enforcement, lease và cleanup. Việc đồng bộ giao diện không thay đổi backend hay bật snapshot.

## Kiểm chứng

```sh
cargo check --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --manifest-path bins/sandbox-desktop/Cargo.toml --locked
```

Desktop có workspace riêng. Workflow `Desktop tests` chạy test trên Windows và Ubuntu x86_64. Test model không kiểm tra trực quan hộp chọn file hoặc clipboard. Khi nghiệm thu thủ công, dùng cùng endpoint trên ba giao diện, tạo VM tùy chỉnh, đối chiếu ID và TTL, copy hai chiều, kiểm tra cổng trước và sau stop/start, hủy rồi xác nhận Compose down và kiểm tra volume còn nguyên. Sau destroy, xác nhận ID biến mất khỏi cả ba giao diện.
