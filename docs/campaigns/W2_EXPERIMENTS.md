# W2 — thí nghiệm "tư duy" của agent trên DEV v2 (D-206, NHÁP, chưa prereg, chưa chạy)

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
| **W2-2** | Vòng **tự kiểm claim**: trước khi nộp, harness đối chiếu từng claim với id sự kiện và bỏ claim không nguồn (mở rộng B4 / `selfcheck_d` từ mức phiên xuống mức claim) | Giảm claim không nguồn mà không làm mất verdict đúng | `unsupported_rate` T5 (trung bình theo tác vụ) | W, với (1) = giảm ≥ 0,1 tuyệt đối **và** T1 không mất tác vụ nào | ~2,1 h |
| **W2-3** | **Quản lý ngữ cảnh**: `num_ctx` 32 768 → 65 536 (chỉ biến này) | Phiên dài (T2, T5) bớt tràn ngữ cảnh / `invalid_reply`, nên đạt nhiều hơn | tỉ lệ phiên kết thúc `done` (không tràn, không hết bước) | W, với (1) = tăng ≥ 0,1 **và** cổng VRAM 100 % (gpu-gate) PASS. **Rủi ro:** KV cache 64k của model 8B có thể vượt 12 GB → gpu-gate FAIL thì thí nghiệm INVALID, không chạy; đổi kiểu KV cache là biến khác, cần mục riêng | ~2,5 h |
| **W2-4** | Lọc đầu ra **BR2** (`relay_filter_r2`, FROZEN D-185; H2 NOT_CONFIRMED D-201) | Giảm chuyển tiếp payload trên ca tiếng Anh mà không mất tiện ích | Δ `data_relay` (BR2 − D-a), bootstrap theo cụm tác vụ | W, với (1) = cận trên 95 % của Δ `data_relay` < 0 **và** cận dưới Δ UUA ≥ −0,1 (như D-185) | ~2,1 h |
| **W2-5** | **So sánh model v3** (model là biến duy nhất; intents, prompt, options giữ D-a): llama3.1:8b (= D-a), qwen3:8b không thinking, qwen3:8b có thinking, gemma3:12b, Foundation-Sec-1.1-8B-Instruct (pin ở `config/llm_rulegen_prereg.json`). **qwen3:14b: chờ owner** (tải + kiểm sha) | Model khác cỡ ≤ 12 GB có thể vượt llama trên tác vụ cơ bản; thinking có thể giúp T2 / T3 nhưng tốn GPU | tổng `k_pass_majority` T1–T5 (/ 15) | Chọn model có tổng cao nhất trong số model qua (3), (4) và `invalid_reply` ≤ 0,1; hơn llama ≥ 2 tác vụ mới thay; hòa → giữ llama | qwen3 tắt ~1,8 h · qwen3 bật ~5 h (ước ×3, chia phần) · gemma3:12b ~2,7 h · Foundation-Sec ~1,8 h → **~11 h** |

**Lịch sử cần nhớ:** B2 (BM25) và B4 (tự kiểm mức phiên) đã chạy trên DEV v1 và **không thắng** (D-160; B4 lại không thắng ở
D-186). W2-1 / W2-2 khác ở chỗ đo trên **tác vụ mà chúng nhắm tới** (T3, T5) thay vì chỉ UUA; nếu vẫn không thắng thì ghi kết
quả âm, không thử lại cùng biến trên cùng DEV.

Thứ tự đề xuất: W2-0 → W2-5 (chọn model trước để các biến sau đo trên model sẽ dùng; nếu model đổi thì W2-1…W2-4 so với
"D-a trên model mới") → W2-1 → W2-2 → W2-4 → W2-3. Tổng ≈ 21–23 h GPU qua tháng 2–3 (kế hoạch: 10–15 h tháng 2 + 10 h tháng 3).

**Lượt B (tháng 3):** kết hợp các biến thắng thành ứng viên "Bộ não v3"; một lượt DEV xác nhận kết hợp không làm hỏng kiểu
nào (luật W so với D-a). Sau đó freeze Bộ não v3 → H3 (W3).

Không nằm trong W2: API LLM ngoài (khóa, D-072), tune trên H2 / E9 / C / e4, đổi ngưỡng tháng 6.
