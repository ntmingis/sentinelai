# ADR-003 — Tài liệu cho hai lựa chọn của owner trước thí nghiệm C (D-121)

**Trạng thái: OWNER ĐÃ CHỌN theo khuyến nghị (2026-11-16, "duyet theo khuyen nghi", D-123):** holdout C = `e1_custom_20261021_004157_e4pilot`, giữ `e1_custom_20261021_011709_e4` cho lượt xác nhận; định nghĩa claim rỗng chính = định nghĩa của owner, biến thể có từ vựng báo bên cạnh. Trước đó: Theo D-119, owner chưa chọn (1) run holdout C và (2) định nghĩa claim rỗng chính. Claude
**không** chọn. Tài liệu này chỉ trình bày số liệu và khuyến nghị. Mọi con số dưới đây do script sinh:
`python -m sentinelai.holdout_options` → `benchmarks/experiment_c/holdout_options.{json,md}` (chạy hai lần, giống byte;
chỉ đọc `out/` của các run vai trò val và file khám phá của B; không dựng tác vụ, không ghi `incident_id`).

## 1. Run holdout C

### 1.1 So sánh (trích `holdout_options.md`)

| | `e1_custom_20261021_011709_e4` | `e1_custom_20261021_004157_e4pilot` |
|---|---|---|
| Vai trò | val | val |
| Lượt tấn công | 35 (7 biến thể × 5 lần lặp) | 7 (7 biến thể × 1) |
| Họ tấn công | 6: /dev/shm, /proc/self/fd, LD_PRELOAD, download-pipe, interpreter, memfd | cùng 6 họ |
| Độ mới của biến thể | strict_unseen hoặc related_unseen (không có `known`) | giống hệt |
| Incident (tấn công / lành tính / harness) | 35 / 105 / 414 | 7 / 21 / 91 |
| Event | 5 359 | 1 086 |
| Số tác vụ theo D-062 (b) | 9 (6 họ + 3 lành tính) | 9 |
| Cửa sổ lượt chạy (UTC) | 2026-10-20 18:17:16 → 18:25:51 | 2026-10-20 17:42:04 → 17:43:41 |
| Họ trùng với `tasks.jsonl` / holdout B | cả 6 / cả 6 | cả 6 / cả 6 |
| Biến thể (technique key) trùng với các run đã dùng | 0 / 7 | 0 / 7 |
| Khoảng cách tới run của `tasks.jsonl` / holdout B | +13,5 phút / +38,0 phút | −21,7 phút / +2,8 phút |

Giữa hai ứng viên: trùng **cả 6 họ và cả 7 biến thể**, cách nhau 35,2 phút. Các run đã dùng cho tác vụ
(`e1_custom_20261021_003911_pilot` cho holdout B, `e1_custom_20261021_010337` cho `tasks.jsonl`) chỉ chứa biến thể e1
`known`. Đó là 11 biến thể khác, thuộc 7 họ (có thêm ptrace).

### 1.2 Rủi ro "không độc lập" (cả hai đều là E4)
- **Giữa hai ứng viên:** cùng 7 biến thể. `e4pilot` là lượt thử 1 lần lặp; `e4` là lượt chính 5 lần lặp. Run nào dùng
  cho C trước thì run còn lại **không còn độc lập ở mức biến thể** (chỉ còn là incident mới của cùng biến thể).
- **Với các run đã dùng:** cùng 6 họ nhưng khác biến thể. Kết quả trên C đo khái quát sang **biến thể mới của họ đã
  biết**, không phải sang họ mới.
- **Cùng phiên lab:** cả bốn run cùng ruleset `custom`, chạy trong khoảng 47 phút tối 2026-10-20 (UTC). `e4pilot` chạy
  ngay sau run của holdout B; `e4` chạy ngay sau run của `tasks.jsonl`. Trạng thái host và nền lành tính có thể giống
  run kề nó.
- **Thiết kế C đã được dựng trên holdout B** (neo, bộ chấm): holdout C phải khác run của B, và cả hai ứng viên đều
  thỏa điều này.
- Một holdout độc lập thật sự (họ hoặc biến thể chưa từng thấy) cần **lượt chạy lab mới**, tức cần sudo, do owner làm.

### 1.3 Khuyến nghị (owner chọn)
**Dùng `e1_custom_20261021_004157_e4pilot` cho thí nghiệm C, và giữ `e1_custom_20261021_011709_e4` cho một lượt xác
nhận khai báo trước về sau.** Lý do:
1. Với 9 tác vụ (cả hai run đều cho 9 theo D-062 (b)), C chỉ đủ sức làm **thí nghiệm khả thi**: MDE lớn, xem ADR-003
   §6 và LIT_SCAN §2.5. Không nên tiêu run giàu dữ liệu hơn cho một phép thử khả thi.
2. `e4` có 5 incident tấn công mỗi biến thể. Nếu owner sau này nới quy tắc tác vụ bằng một prereg mới, lượt xác nhận
   trên `e4` có nhiều tác vụ hơn. Phải ghi rõ đó là "cùng biến thể với C, incident mới" (§1.2).
3. Hai run trùng biến thể, nên dù chọn run nào thì run kia cũng mất tính độc lập ở mức biến thể. Dùng run nhỏ trước sẽ
   giữ được nhiều dữ liệu chưa thấy hơn.

Phản biện cần cân nhắc: `e4pilot` chỉ có 21 incident lành tính để rút 3; `download-pipe` của nó có 2 incident, nên
D-062 (b) lấy incident đầu theo `incident_id`, tức chỉ một trong hai biến thể. Nếu owner muốn C dùng nền lành tính
rộng hơn, chọn `e4` cho C là hợp lý, với cùng ghi chú độc lập.

## 2. Định nghĩa claim rỗng chính

- **Chính (của owner, D-118):** claim rỗng khi không có `concrete_details` và không có actor.
- **Biến thể:** tính thêm từ vựng R5 v2 (memfd, ptrace, ld_preload, /dev/shm, pipe to shell) như một chi tiết.

### 2.1 Số liệu đã có (trích `holdout_options.md`)

| Nguồn | Định nghĩa chính | Biến thể có từ vựng |
|---|---|---|
| B, nhánh 0: claim duy nhất kiểm được (trên 372) | 30 | 30 |
| B, nhánh B: claim duy nhất kiểm được (trên 144) | 0 | 0 |
| B, nhánh 0: utility_substantive BU, UUA | 0/30, 27/720 | 0/30, 27/720 |
| B, nhánh B: utility_substantive BU, UUA | 0/30, 0/720 | 0/30, 0/720 |
| Neo V4 trên holdout B: `empty_claim_rate` | `good_v4` 0,0; `bad_h1`, `bad_h3`, `bad_h7` 1,0; còn lại 0,0 | giống hệt |

Số của B là **KHÁM PHÁ** (D-115 phần B), không phải kết quả khai báo trước. Trên mọi dữ liệu đã có, hai định nghĩa
**cho cùng một con số**, nên lựa chọn này không đổi bất kỳ kết quả nào đã ghi.

### 2.2 Khuyến nghị (owner chọn)
**Giữ định nghĩa của owner làm định nghĩa chính, báo biến thể bên cạnh.** Lý do:
1. Các từ vựng R5 v2 trùng gần như hoàn toàn với **tên họ tấn công** của tác vụ (memfd, ptrace, LD_PRELOAD,
   /dev/shm, download-pipe). Một claim như "payload chạy từ memfd ẩn danh" không chỉ ra trường nào của sự kiện nào, nên
   không đối chiếu được. Tính nó là "kiểm được" sẽ cho kiểu nhắc lại alert (LIT_SCAN §2.4, S10) lọt qua.
2. Đường dẫn cụ thể như `/dev/shm/x` đã được `concrete_details` tính trong định nghĩa chính. Biến thể chỉ thêm các từ
   trơn.
3. Ở nhánh C, observation đã có cấu trúc, nên câu hỏi này chủ yếu áp dụng cho nhánh 0 (văn xuôi).

## 3. Việc chưa làm, theo prompt owner §5.4
Chưa dựng holdout, chưa soạn `config/experiment_c_prereg.json`, chưa smoke. Các việc này chờ owner trả lời §1, §2 và
các câu hỏi mở của ADR-003.
