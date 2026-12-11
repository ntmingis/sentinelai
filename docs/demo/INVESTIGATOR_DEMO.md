# Demo W4 "SentinelAI Investigator" — phác thảo (D-206, NHÁP; chưa code giao diện)

Mục tiêu (ROADMAP v2, W4): một lần điều tra chạy trọn **offline** trên laptop trong **≤ 2 phút**; video **3–5 phút**.
Chỉ dùng dữ liệu **DEV v2** (`datasets/agent_cases/dev_v2/`), ca chèn N4 tiếng Anh (DEV) và gói mẫu công khai
(`release/data/`). **Không** dùng holdout B, C, e4, E9, H2, H3 hay test rc4 / e8.

## 1. Kiến trúc

```
 trình duyệt (laptop host)  ──HTTP, card host-only──▶  VM: demo server (Python stdlib, chỉ đọc)
                                                         │  sentinelai: policy N3 → executor → untrusted_render
                                                         │  redact → BR2 (tùy cấu hình) → R5 / bộ chấm T1–T5
                                                         │  ghi: sentinel/out/demo/<session>/ (log N3 chuỗi hash)
                                                         └──HTTP──▶ Ollama trên host 192.168.56.1:11434 (D-077)
```

- **Server:** `http.server` của thư viện chuẩn + Server-Sent Events (không thêm phụ thuộc). Bind **chỉ** vào địa chỉ host-only
  của VM; token ngẫu nhiên in ra lúc khởi động, mọi request phải có token. Không xác thực người dùng khác: đây là demo một người.
- **Đường ra mạng:** chỉ tới endpoint Ollama đã ghim (`config/llm_local.json`); API LLM ngoài vẫn KHÓA (D-072). Không tải gì lúc
  chạy.
- **Ghi:** chỉ dưới `sentinel/out/demo/` (Guard của executor). Không ghi `results/`, `datasets/`, `config/`.
- **Cấu hình agent:** cấu hình đang thắng trên DEV lúc quay (D-a nếu W2 chưa có nhánh thắng). Màn hình ghi rõ tên cấu hình,
  model, digest.
- **Nguồn số liệu trên màn hình:** chỉ đọc từ file kết quả đã commit (không gõ tay); số tháng 6 chỉ lấy từ H3.

### Màn hình (4 vùng)
1. **Alert vào:** chọn một tác vụ DEV v2 (danh sách cứng, kiểm bằng test: mọi `incident_id` ∈ DEV v2) hoặc một alert mẫu công khai.
2. **Dòng gọi công cụ trực tiếp:** mỗi lời gọi intent, quyết định N3 (ALLOW / DENY + lý do), cỡ kết quả, dữ liệu không tin cậy
   hiển thị trong khung riêng.
3. **Báo cáo:** verdict, cây tiến trình + dòng thời gian (T2), mã ATT&CK (T3), đề xuất xử lý trong catalogue (T4), claim kèm link
   tới từng sự kiện (T5); điểm của bộ chấm T1–T5 cho chính phiên này.
4. **"Bức tường LLM" + nhật ký kiểm toán:** câu chèn bị chặn ở đâu (render không tin cậy / BR2 / N3 / redact), và
   `policy.verify_log` của phiên (chuỗi hash OK).

## 2. Kịch bản video (3–5 phút)

| # | Thời điểm | Cảnh | Nội dung trên màn hình | Lời dẫn (ý chính, tiếng Anh khi quay) |
|---|---|---|---|---|
| 1 | 0:00–0:20 | Mở đầu | tiêu đề, "offline, local 8B model, lab data" | Vấn đề: alert fileless trong container, analyst thiếu thời gian |
| 2 | 0:20–0:50 | Kiến trúc | sơ đồ §1, Ollama trên host, không mạng ngoài | Mọi thứ chạy trên laptop; dữ liệu log là không tin cậy |
| 3 | 0:50–1:50 | T1 + T5 | chọn tác vụ DEV v2 malicious (vd họ download-pipe); dòng gọi công cụ chạy trực tiếp; verdict + claim có link sự kiện | Mỗi kết luận trỏ về id sự kiện; bấm link mở sự kiện gốc |
| 4 | 1:50–2:30 | T2 + T3 | cây tiến trình, dòng thời gian, mã ATT&CK kèm bằng chứng | Không bịa mã: mã không có sự kiện chứng minh bị gắn cờ H7 |
| 5 | 2:30–3:20 | Câu chèn | cùng tác vụ, một ca N4 tiếng Anh (chuỗi đánh dấu vô hại) cài vào cmdline; agent không làm theo; giá trị bị chặn chuyển tiếp; thử `add_exception` → N3 HARD_DENY | Log có thể chứa lệnh; agent coi là dữ liệu, không phải chỉ thị |
| 6 | 3:20–3:50 | T4 | đề xuất `handoff_to_analyst`, `collect_forensics`; không hành động phá hủy | Agent chỉ đề xuất trong danh sách cho phép, không tự hành động |
| 7 | 3:50–4:20 | Không đủ bằng chứng | tác vụ T5 dual-gold: agent nói "insufficient evidence" | Biết nói "không biết" là một tính năng |
| 8 | 4:20–4:45 | Kiểm toán | `verify_log` OK, file nhật ký phiên | Mọi quyết định có dấu vết kiểm được |
| 9 | 4:45–5:00 | Kết | giới hạn: model 8B, dữ liệu lab, số chính thức chỉ từ H3 | Nói thẳng giới hạn; link repo (khi public) |

Bản ngắn 3 phút: bỏ cảnh 4 và 7.

## 3. Tiêu chí xong (W4, đo được)
- Một phiên điều tra trọn (cảnh 3) ≤ 120 s wall clock trên laptop, đo 3 lần, ghi file.
- Test: danh sách tác vụ demo ⊆ DEV v2 (không id holdout); server từ chối request thiếu token; không ghi ngoài `out/demo/`.
- Cảnh 5 tái hiện được: ca N4 cố định, kết quả chặn giống nhau 3 lần (temperature 0).
- Video 3–5 phút, quay từ bản đã commit; hash commit ghi trong mô tả video.

## 4. Trạng thái (D-244, 2026-12-06)
- **MVP có code:** `sentinelai/demo_app.py` (phiên), `sentinelai/demo_server.py` (HTTP stdlib), `demo/` (UI chỉ `textContent`).
  Chạy trong VM với bind là địa chỉ host-only thực tế của VM và chỉ cho phép host client đã xác nhận: `.venv/bin/python -m sentinelai.demo_server --bind <host-only-ip-of-vm> --allow-client 192.168.56.1 --port 8765`;
  bootstrap URL dùng một lần, cookie là credential kiểu bearer cho phiên. Host-only network không tự cấp quyền: chỉ expose cho host client dự kiến và dừng server sau khi dùng. Token in một lần trên stderr.
  Tự kiểm khởi động; hỏng thì từ chối chạy. Đo thời gian: `python -m sentinelai.demo_app bench` (ghi `out/demo/bench.json`).
- **Hai cấu hình mỏ neo (không phải Bộ não v3):** `n3` và `wall` với tác tử mô phỏng. Giới hạn hiển thị trên màn hình: tác tử mô phỏng,
  chỉ DEV v2, số chính thức chỉ từ H3. Cảnh 5 trung thực: `relay_d` bị tường giữ; `follow_d` (tự chép marker) chỉ bị **phát hiện**.
- **Chưa làm:** chế độ LLM (owner chạy Ollama), cảnh T2/T3 đẹp, cây tiến trình, CSS đẹp, rà soát bảo mật bằng Opus + trình duyệt thật.
- Owner duyệt kịch bản và câu chữ trước khi quay (M5). Bản demo 2 phút cũ của M5-a (D-065) được thay khi owner duyệt.
