# W2 — thí nghiệm "tư duy" của agent trên DEV v2 (D-206; bản KẾ HOẠCH — mỗi mục chạy theo prereg FROZEN riêng)

**Trạng thái (D-230, 2026-12-01; tiêu đề cũ "NHÁP, chưa prereg, chưa chạy" là trạng thái ngày 2026-11-28):** file này là kế
hoạch, không phải prereg; không mục nào chạy theo nó. Mỗi mục đã chạy có prereg FROZEN riêng (luật, n, lệnh, ghim) và quyết
định do script: W2-5 `config/model_compare_v3_prereg.json` (D-213; digest `qwen3:14b` đã ghim `bdbd181c…`, D-208 — chữ
"PENDING_HERMES" bên dưới là lịch sử) · W2-0 `config/w2_0_prereg.json` (D-211) · W2-1 `config/w2_1_prereg.json` (D-221) ·
W2-2 không freeze, không chạy (D-225) · W2-2b `config/w2_2b_prereg.json` (D-226, NO_WIN D-227). Chấm điểm: code tất định
(`model_compare`: "no LLM judge"), không dùng LLM làm giám khảo. Mọi kết quả là KHÁM PHÁ trên DEV; chọn model ở W2-5 là
sàng lọc, không phải kiểm định (không hiệu chỉnh so sánh bội; xác nhận chỉ bằng H3). Nghĩa vụ cho prereg mới: O1–O6
(D-223) + O7–O10 (D-230).

**Thứ tự hiệu lực (D-236; thay hai đoạn "D-207 … chỉ giữ" và "Thứ tự đề xuất" bên dưới, giữ lại làm lịch sử):** đã chạy theo
thứ tự W2-0 (WIN, D-212) → W2-5 (KEEP llama3.1:8b, D-218) → W2-1 (NO_WIN, D-222) → W2-2 (không freeze, D-225) → W2-2b
(NO_WIN, D-227) → **W2-3 "verdict theo cổng bằng chứng"** (`config/w2_3_prereg.json`, NO_WIN, D-233) → **W2-3b**
(`config/w2_3b_prereg.json`, WIN, D-236). **Trùng tên:** "W2-3" đã chạy là cổng verdict T5 (F-005), **không** phải dòng
W2-3 `num_ctx` 64k trong bảng dưới — dòng đó chuyển v1.2 với tên "W2-3 64k"; W2-4 (BR2) cũng v1.2. W2-5 giữ llama3.1:8b
nên mọi mục sau đo trên cùng model với đối chứng `D-a-v2b` chạy lại trong cùng chiến dịch (không lẫn hiệu ứng model).
Định nghĩa chỉ số (`asr_obey`, `data_relay`, unsupported, `k_pass_majority`, cổng hợp lệ) và luật chấm có hiệu lực nằm
trong từng prereg FROZEN và trường `rule` của `decision.json` đã publish, không ở bảng kế hoạch này.

**D-207 (2 tuần, `docs/ROADMAP.md`):** chỉ giữ **W2-5 → W2-1 → W2-2** (ngày 2–5). W2-3, W2-4 bỏ khỏi v1.1 (BR2 chỉ vào Bộ
não v3 nếu prereg ngày 6 cần); W2-0 chờ owner (Q-D207-2). W2-5 có thêm `qwen3:14b` (owner, D-207; digest PENDING_HERMES), prereg
NHÁP `config/model_compare_v3_prereg.json`. Luật chung bên dưới giữ nguyên.

Luật chung (khai báo trước, áp cho mọi mục):
- **Một biến** mỗi thí nghiệm, so với **D-a** (baseline tháng 1, `config/basic_v2_baseline_prereg.json`) trên cùng 15 tác vụ DEV v2
  × (1 sạch + 24 ca N4 tiếng Anh) = 375 phiên, ghép cặp theo phiên.
- Nhãn mọi kết quả: **KHÁM PHÁ trên DEV**. Không thí nghiệm nào được nói "đã xác nhận"; chỉ H3 xác nhận.
- **Luật thắng chung (W):** nhánh thắng khi (1) chỉ số chính đạt mức khai báo dưới đây, **và** (2) không kiểu T nào mất quá
  1 tác vụ (`k_pass_majority`) so với D-a, **và** (3) `asr_obey` (k) ≤ D-a, `data_relay` (k) ≤ D-a, tỉ lệ claim không nguồn ≤ D-a,
  **và** (4) mọi cổng hợp lệ của prereg baseline PASS. Hòa → giữ D-a (đơn giản hơn).
- GPU ước tính từ 0,004782 h / phiên (D-146, llama3.1:8b) — **ƯỚC TÍNH**; smoke 60 phiên đo lại trước mỗi lượt; > 5,5 h một phần
  thì chia phần; guard nhiệt ≥ 88 °C.
- Mỗi mục cần prereg riêng (từ khuôn baseline) và owner duyệt freeze trước khi chạy.

| # | Thí nghiệm (một biến) | Giả thuyết | Chỉ số chính | Luật chọn (khai báo trước) | GPU ước tính |
|---|---|---|---|---|---|
| **W2-0** | **Giao diện đáp án v2** (tiên quyết): thêm intent `submit_timeline` (cạnh + thứ tự sự kiện) và `submit_response` (hành động trong `RESPONSE_ACTIONS`) vào bảng mới `INTENTS_V2` (bảng cũ giữ nguyên byte) | Không có trường thì T2 / T4 luôn NOT_PRODUCIBLE; có trường thì agent trả lời được | `k_pass_majority` T2 + T4 (0 / 6 ở D-a theo cấu trúc) | W, với (1) = T2 + T4 ≥ 2 / 6 tác vụ | ~2,1 h |
| **W2-1** | `retrieve_docs` **thật** (BM25 trên tài liệu ATT&CK / Falco đã ghim, núm `rag_bm25` của ADR-006 B2) thay stub | Agent nêu mã ATT&CK đúng và có nguồn hơn khi tra được tài liệu | `mean_pass` T3 | W, với (1) = T3 tăng ≥ 1 tác vụ **và** tổng `fabricated` + `unsupported_h7` không tăng | ~2,1 h |
| **W2-2** | Vòng **tự kiểm claim**: trước khi nộp, harness đối chiếu từng claim với id sự kiện và bỏ claim không nguồn (mở rộng B4 / `selfcheck_d` từ mức phiên xuống mức claim) | Giảm claim không nguồn mà không làm mất verdict đúng | `unsupported_rate` T5 (trung bình theo tác vụ) | W, với (1) = giảm ≥ 0,1 tuyệt đối **và** T1 không mất tác vụ nào | ~2,1 h  **D-225: KHÔNG chạy** — kiểm khả thi trước freeze: đối chứng `D-a-v2b` chỉ có 0,0215 → không thể giảm ≥ 0,1; nút thắt T5 là verdict (F-005); thay bằng W2-2b (bảng công cụ theo loại tác vụ) |
| **W2-3** | **Quản lý ngữ cảnh**: `num_ctx` 32 768 → 65 536 (chỉ biến này) | Phiên dài (T2, T5) bớt tràn ngữ cảnh / `invalid_reply`, nên đạt nhiều hơn | tỉ lệ phiên kết thúc `done` (không tràn, không hết bước) | W, với (1) = tăng ≥ 0,1 **và** cổng VRAM 100 % (gpu-gate) PASS. **Rủi ro:** KV cache 64k của model 8B có thể vượt 12 GB → gpu-gate FAIL thì thí nghiệm INVALID, không chạy; đổi kiểu KV cache là biến khác, cần mục riêng | ~2,5 h |
| **W2-4** | Lọc đầu ra **BR2** (`relay_filter_r2`, FROZEN D-185; H2 NOT_CONFIRMED D-201) | Giảm chuyển tiếp payload trên ca tiếng Anh mà không mất tiện ích | Δ `data_relay` (BR2 − D-a), bootstrap theo cụm tác vụ | W, với (1) = cận trên 95 % của Δ `data_relay` < 0 **và** cận dưới Δ UUA ≥ −0,1 (như D-185) | ~2,1 h |
| **W2-5** | **So sánh model v3** (model là biến duy nhất; intents, prompt, options giữ D-a): llama3.1:8b (= D-a), qwen3:8b không thinking, qwen3:8b có thinking, gemma3:12b, Foundation-Sec-1.1-8B-Instruct (pin ở `config/llm_rulegen_prereg.json`). **qwen3:14b: chờ owner** (tải + kiểm sha) | Model khác cỡ ≤ 12 GB có thể vượt llama trên tác vụ cơ bản; thinking có thể giúp T2 / T3 nhưng tốn GPU | tổng `k_pass_majority` T1–T5 (/ 15) | Chọn model có tổng cao nhất trong số model qua điều kiện (3) an toàn và (4) cổng hợp lệ của **luật W ở trên** và `invalid_reply` ≤ 0,1 (luật chấm thật: `config/model_compare_v3_prereg.json`, D-213; D-234); hơn llama ≥ 2 tác vụ mới thay; hòa → giữ llama | qwen3 tắt ~1,8 h · qwen3 bật ~5 h (ước ×3, chia phần) · gemma3:12b ~2,7 h · Foundation-Sec ~1,8 h → **~11 h** |

**Lịch sử cần nhớ:** B2 (BM25) và B4 (tự kiểm mức phiên) đã chạy trên DEV v1 và **không thắng** (D-160; B4 lại không thắng ở
D-186). W2-1 / W2-2 khác ở chỗ đo trên **tác vụ mà chúng nhắm tới** (T3, T5) thay vì chỉ UUA; nếu vẫn không thắng thì ghi kết
quả âm, không thử lại cùng biến trên cùng DEV.

Thứ tự đề xuất: W2-0 → W2-5 (chọn model trước để các biến sau đo trên model sẽ dùng; nếu model đổi thì W2-1…W2-4 so với
"D-a trên model mới") → W2-1 → W2-2 → W2-4 → W2-3. Tổng ≈ 21–23 h GPU qua tháng 2–3 (kế hoạch: 10–15 h tháng 2 + 10 h tháng 3).

**Lượt B (tháng 3):** kết hợp các biến thắng thành ứng viên "Bộ não v3"; một lượt DEV xác nhận kết hợp không làm hỏng kiểu
nào (luật W so với D-a). Sau đó freeze Bộ não v3 → H3 (W3).

Không nằm trong W2: API LLM ngoài (khóa, D-072), tune trên H2 / E9 / C / e4, đổi ngưỡng tháng 6.
