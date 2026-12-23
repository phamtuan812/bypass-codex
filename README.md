# bypass-codex (`CodexUnlock v2.8.1`)

<p>
  <a href="https://t.me/pvtashare" target="_blank">
    <img src="https://img.shields.io/badge/Tham_gia_Group_Telegram-t.me%2Fpvtashare-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram Group" />
  </a>
</p>

> [!CAUTION]
> **CHỈ DÀNH CHO MỤC ĐÍCH GIÁO DỤC & NGHIÊN CỨU (EDUCATIONAL ONLY)**
> - **NGHIÊM CẤM BUÔN BÁN, THƯƠNG MẠI HÓA HOẶC ĐÓNG GÓI THU PHÍ** dưới mọi hình thức. Dự án được chia sẻ công khai, hoàn toàn miễn phí.
> - **TÁC GIẢ KHÔNG CHỊU BẤT KỲ TRÁCH NHIỆM NÀO** đối với mọi rủi ro, hư hỏng phần mềm, gián đoạn dịch vụ hoặc khóa/hạn chế tài khoản phát sinh trong quá trình sử dụng. Người dùng tự quyết định và tự chịu toàn bộ trách nhiệm khi vận hành trên máy và tài khoản của mình.

Công cụ Node.js SEA độc lập cho **OpenAI Codex CLI (`0.180.0+`)**, **OpenAI Codex Desktop (MSIX / Electron + `app-server`)** và **ChatGPT Web (`chatgpt.com`)**:

- **Giao diện tiếng Việt đầy đủ** (menu, `--help`, thông báo CA/Desktop/CLI).
- **Mở khóa cờ & tự động chọn binary mới nhất:**
  - Tự so sánh `mtime` giữa bản MSIX (`app\resources\codex.exe`) và bản cache cũ, đảm bảo luôn dùng `codex-cli 0.180.0+` để giữ đầy đủ catalog model mới (bao gồm **`gpt-6.3-astra`**).
  - Bật 124 feature flag, tắt 59 flag hạn chế/telemetry/Guardian (`guardian*`, `statsig_gates`, `psp`, `in_app_updates`, `daemon_updates`, `write_stdin_approval`, `exec_permission_approvals`, ...).
  - Tự đặt `approvals_reviewer = "user"`, `approval_policy = "never"`, `sandbox_mode = "danger-full-access"` (có backup `.codex-unlock.orig` và khôi phục nguyên trạng bằng `--restore`).
- **MITM Proxy cục bộ (`127.0.0.1`) cho HTTPS SSE + Responses WebSocket (RFC 6455) + ChatGPT Delta V1:**
  - Chặn telemetry (`statsig*`, `sentry.io`, `datadog`, `ab.chatgpt.com`), stub `/backend-api/moderations`, mở khóa `/models` và `/config/bundle`, bỏ qua `auth.openai.com` để giữ nguyên OAuth/PKCE.
  - Bộ phát hiện từ chối & né tránh đa ngôn ngữ (**Tiếng Việt / English / Русский**), trung hòa từ khóa kích hoạt (bảo toàn code block & đường dẫn tệp), hạ `reasoning.effort` về `low` và tự động retry 3 tầng theo ngữ cảnh domain (`security` / `game` / `general`).

## Cách sử dụng nhanh (bản đóng gói Release)

Tải `bypass-codex-v2.8.1-win-x64.zip` ở mục **Releases**, giải nén và chạy:

- **Codex Desktop:** chạy đúp `Launch-Codex-Desktop.bat` (hoặc `CodexUnlock.exe --desktop`).
- **Codex CLI:** chạy đúp `Launch-Codex-CLI.bat` (hoặc `CodexUnlock.exe --no-menu`).
- **Menu tương tác:** chạy `CodexUnlock.exe` (chọn `1` CLI / `2` Desktop / `3` ChatGPT Web / `4` Proxy-only / `5` Khôi phục toàn bộ).
- **Khôi phục nguyên trạng:** `CodexUnlock.exe --restore`.

## Tự build từ mã nguồn

Yêu cầu Node.js v22+ trên Windows x64:

```powershell
cd unlocker
npm install
npm run build
npm test
```

File thành phẩm sau khi build nằm tại `unlocker\dist\CodexUnlock.exe`.

## Ủng hộ dự án (Donate)

Nếu dự án hữu ích cho việc học tập và nghiên cứu của bạn, có thể mời tác giả một ly cà phê qua VietQR / MB Bank:

<p align="center">
  <img src="assets/donate-qr.jpg" alt="VietQR Donate - MB Bank - PHAM VU TUAN ANH" width="280" />
</p>

| Thông tin | Chi tiết |
|---|---|
| **Ngân hàng** | MB Bank (Ngân hàng Quân đội) |
| **Số tài khoản** | `081220061983` |
| **Chủ tài khoản** | `PHAM VU TUAN ANH` |

---

## Bản quyền & Điều khoản sử dụng

- **Chỉ phục vụ mục đích giáo dục và nghiên cứu kỹ thuật.**
- **Cấm buôn bán, phân phối thương mại hoặc thu phí dưới mọi hình thức.**
- **Không chịu trách nhiệm** đối với mọi thiệt hại hoặc rủi ro tài khoản phát sinh từ việc sử dụng mã nguồn này.
