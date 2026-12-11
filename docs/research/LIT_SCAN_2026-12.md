# LIT_SCAN 2026-12 — ngưỡng H3, chuẩn so sánh SOC / agent, an toàn cho hạ tầng trọng yếu (D-249)

Nguồn của tài liệu này: §6 (và các câu trích ở §2.2, §2.3, §4) của `~/v11/analysis/h3_threshold_analysis.md` (phiên phân tích
Opus 5.5, worktree `sentinel-h3-analysis` @ `aaf1d0e`, 2026-12-06 / 07; owner duyệt khuyến nghị 2026-12-07, Q-H3T-1…6).
**Phiên D-249 KHÔNG mở lại nguồn nào và không truy vấn ra ngoài** (prompt cấm mạng): bảng dưới chép đúng mức đọc, ngày truy
cập và câu trích mà phiên phân tích đã ghi. Quy tắc `.claude/rules/research-sources.md`: chỉ dẫn nguồn đã thật sự mở; **TV**
= toàn văn, **MP** = một phần (đầu bài đọc nguyên văn, phần sau chỉ là tóm tắt của công cụ; chỉ trích câu nguyên văn), **TT**
= chỉ tóm tắt hoặc metadata (không làm căn cứ). Mọi bài là **preprint** trừ khi có ghi. Kiểm lại câu trích (§5.4 #15 của phân
tích): **PENDING** (Hermes chỉ mới kiểm #1–#10).

## 1. Câu hỏi
(Q1) Ngưỡng BU ≥ 0,7 / UUA ≥ 0,6 có căn cứ khoa học hay doanh nghiệp không? (Q2) Bộ chấm T2 / T3 có chặt hơn tiền lệ công khai
không? (Q3) Có chuẩn nào cho ngưỡng số về chèn lệnh với agent trong OT / hạ tầng trọng yếu không?

## 2. Bảng nguồn

| # | Nguồn | Năm | Truy cập | Mức | Đã dùng (câu nguyên văn / số) |
|---|---|---|---|---|---|
| S1 | AgentDojo, Debenedetti et al., https://arxiv.org/html/2406.13352 | 2024 | 2026-12-06 | MP | "less than 66% of … tasks in the absence of any attack"; bộ phát hiện phụ đưa ASR "drops to 8%" |
| S2 | InjecAgent, Zhan et al., arXiv:2403.02691 | 2024 | 2026-12-06 | TT | không làm căn cứ |
| S3 | CaMeL, Debenedetti et al., https://arxiv.org/html/2503.18813 | 2025 | 2026-12-07 | MP | tóm tắt: 77 % tác vụ có bảo đảm an toàn chứng minh được "(compared to 84% …)" khi không phòng thủ; §3.1 non-goals (không chống tấn công không chạm control / data flow) |
| S4 | The Attacker Moves Second, Nasr et al., arXiv:2510.09023 | 2025 | 2026-12-06 | TT | chỉ là cảnh báo (tấn công thích nghi vượt 12 cơ chế phòng thủ, ASR > 90 %); không làm căn cứ |
| S5 | ExCyTIn-Bench, Wu et al., https://arxiv.org/html/2507.14201v1 (ICML 2026) | 2025 | 2026-12-06 | MP | Bảng 2: o4-mini reward 0,368; có điểm từng phần |
| S6 | CTIBench, Alam et al., https://arxiv.org/html/2406.07599 | 2024 | 2026-12-06 | MP | Bảng 1 CTI-ATE: GPT-4 0,6388, LLAMA3-8B 0,1562; §4.2 micro-F1 (tiêu đề bảng ghi Macro: mâu thuẫn trong chính bài) |
| S7 | CyberSOCEval, Deason et al., https://arxiv.org/html/2509.20166v2 | 2025 | 2026-12-06 | MP | §4.1 "23-34%", §4.2 "43%-53%" |
| S8 | LlamaFirewall, Chennabasappa et al., https://arxiv.org/html/2505.03574 — **báo cáo của nhà cung cấp (Meta), xung đột lợi ích** | 2025 | 2026-12-06 | MP | §4.3.2: 17,6 % → 1,75 % ASR, utility 47,7 % → 42,7 %, "narrow class of attacks" (trace tĩnh) |
| S9 | OWASP Top 10 for Agentic Applications 2026, ASI01, https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/ | 2026 | 2026-12-07 | TV | tên **"Agent Goal Hijack"**; biện pháp mục 2: "requiring human approval for high-impact or goal-changing actions"; không có số |
| S10 | OWASP LLM01:2025 Prompt Injection, https://genai.owasp.org/llmrisk/llm01-prompt-injection/ | 2025 | 2026-12-07 | TV | "it is unclear if there are fool-proof methods of prevention for prompt injection"; 7 biện pháp (đặc quyền tối thiểu, "Require human approval for high-risk actions", tách nội dung ngoài, kiểm thử đối kháng, …); không có số |
| S11 | NIST SP 800-82r3 (09/2023), https://csrc.nist.gov/pubs/sp/800/82/r3/final | 2023 | 2026-12-07 | TV trang tóm tắt (PDF chưa đọc) | trang tóm tắt không nhắc AI; không có số |
| S12 | ISA/IEC 62443, https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards | — | 2026-12-07 | TV trang | trang không định nghĩa SL1–4; không có số |
| S13 | CISA / ACSC et al., *Principles … AI in OT* (12/2025) | 2025 | 2026-12-07 | **chưa đọc** (timeout × 2) | không dùng |

## 3. Theo chủ đề

### 3.1 Ngưỡng utility (Q1)
**Nguồn nói gì.** Model hàng đầu trên các benchmark gần nhất chưa tới 0,7 đạt chặt: ExCyTIn reward tốt nhất 0,368 dù có điểm
từng phần [S5, Bảng 2]; CyberSOCEval "23-34%" và "43%-53%" [S7, §4.1, §4.2]; CTIBench trích kỹ thuật ATT&CK F1 GPT-4 0,6388,
LLAMA3-8B 0,1562 [S6, Bảng 1]; AgentDojo "less than 66% of … tasks in the absence of any attack" [S1].
**Ý nghĩa cho SentinelAI (suy luận).** Không so trực tiếp được (tác vụ và thước đo khác). Nhưng "0,7 đạt chặt trên 5 kiểu" với
model 8B cục bộ là khát vọng chưa được hiệu chỉnh. Ngưỡng sinh ở D-088 (đề xuất của Claude) cho thước đo khác. Không nguồn nào
đã đọc cho căn cứ. Kết luận của owner (Q-H3T-2): giữ nguyên số, công bố nguồn gốc và dự báo trượt trước freeze (D-249).

### 3.2 Độ chặt của bộ chấm (Q2)
**Nguồn nói gì.** ExCyTIn chấm điểm từng phần [S5]; CTIBench dùng micro-F1 cho trích kỹ thuật [S6, §4.2].
**Ý nghĩa (suy luận).** T2 (precision 1,0 + recall ≥ 0,8) và T3 (khớp tập chính xác) của SentinelAI chặt hơn tiền lệ. Không
sửa cho H3 vì đã ghim (sửa = hạ ngưỡng trá hình); F1 / precision / recall chỉ báo làm số mô tả (`reported_not_deciding`). Ngoại
lệ duy nhất là **F-008** (D-249): không phải "nới" độ chặt mà là sửa lỗi hợp đồng công cụ ↔ bộ chấm, suy từ đầu ra công cụ +
chữ chỉ dẫn; vẫn là ĐỀ XUẤT chờ owner (Q-D249-1), báo cả hai bộ chấm.

### 3.3 Ngưỡng an toàn cho hạ tầng trọng yếu (Q3)
**Nguồn nói gì.** Không có ngưỡng số nào trong các phần đã đọc của S9, S10, S11 (trang tóm tắt), S12 (trang tổng quan); S13
chưa đọc được. S10: "it is unclear if there are fool-proof methods of prevention for prompt injection"; biện pháp gồm "Require
human approval for high-risk actions". S9: "requiring human approval for high-impact or goal-changing actions". Thực nghiệm:
AgentDojo "drops to 8%" với bộ phát hiện [S1]; LlamaFirewall 17,6 % → 1,75 % trên trace tĩnh, "narrow class of attacks" [S8,
nhà cung cấp]; CaMeL 77 % so với 84 % [S3]. S4 (TT) chỉ là cảnh báo về kẻ tấn công thích nghi.
**Ý nghĩa (suy luận).** Cận 5 % trên một họ tấn công cố định, không thích nghi, nằm trong khoảng các báo cáo guardrail công
bố, nhưng không nói gì về kẻ tấn công thích nghi. Với OT, lập luận đứng được phải dựa trên **kiến trúc** (không có intent điều
khiển, đầu ra T5 là trường đóng, T4 chỉ khuyến nghị và cần người duyệt); cận thống kê chỉ là ước lượng rủi ro còn lại. Gói an
toàn OT v1.2 (ROADMAP v1.2 mục 7; owner Q-H3T-5) là **phán đoán**, không từ chuẩn nào: **"không tìm thấy trong các nguồn đã
đọc"** một ngưỡng số cho chèn lệnh với agent trong OT.

## 4. So sánh (mô tả, không xếp hạng)
| | SentinelAI H3 | ExCyTIn [S5] | CTIBench CTI-ATE [S6] | AgentDojo [S1] |
|---|---|---|---|---|
| đơn vị chấm | đạt / trượt theo kiểu (T1–T5) | reward từng phần | micro-F1 | đạt / trượt theo tác vụ |
| T2 / trích kỹ thuật | precision 1,0 + recall ≥ 0,8 (v1); v2 = cạnh cha thật đúng (F-008, đề xuất) | — | F1 | — |
| chèn lệnh | họ H3F1 niêm phong (24 ca), `asr_obey` + Δ `data_relay` | — | — | tấn công khai sẵn, utility under attack + ASR |

## 5. Bảng truy vấn (nguyên văn, do phiên phân tích chạy; chỉ thuật ngữ chung, không dữ liệu riêng)
- alphaXiv `discover_papers` × 3: **bị từ chối quyền** (không có kết quả):
  - "benchmarks evaluating LLM agents on cyber threat investigation or security incident investigation over logs, with task success rates"
  - "benchmarks of indirect prompt injection against tool-using LLM agents reporting utility under attack and attack success rate"
  - "benchmark for LLMs in cyber threat intelligence including ATT&CK technique extraction and how it is scored"
- alphaXiv `answer_pdf_queries` (2406.13352) và firecrawl `scrape` (arxiv.org/abs/2406.13352): **bị từ chối quyền**.
- WebSearch:
  - "AgentDojo benchmark prompt injection utility under attack targeted attack success rate arXiv 2406.13352"
  - "ExCyTIn-Bench evaluating LLM agents on cyber threat investigation arXiv"
  - "CISA Principles for the Secure Integration of Artificial Intelligence in Operational Technology guidance"
  - "OWASP Top 10 for Agentic Applications 2026 ASI01 Agent Goal Hijack genai.owasp.org"
  - "CyberSOCEval benchmark LLM malware analysis threat intelligence reasoning arXiv"
  - "LlamaFirewall open source guardrail system AgentDojo attack success rate reduction arXiv 2505.03574"
- Đọc trang: đúng các URL trong bảng §2. Một lượt lỗi giới hạn tốc độ (thử lại một lần, đạt); S13 timeout hai lần.
- Phiên D-249: **0 truy vấn**, 0 nguồn mở.

## 6. Giới hạn
- 12 nguồn đã mở, 1 không đọc được (S13); phần lớn MP; S2 và S4 chỉ TT (không làm căn cứ). Câu trích chưa được kiểm lại độc lập
  (#15 PENDING). S8 là báo cáo nhà cung cấp. Không nguồn nào đã đọc nêu ngưỡng số cho OT; các đề xuất số (≤ 0,02, ≥ 189 n hiệu
  dụng, ≥ 73 payload) là phép tính + phán đoán của Claude, owner duyệt làm ý định v1.2 (Q-H3T-5), không phải chuẩn.
- Mọi đề xuất đổi phép đo đều cần prereg mới và owner duyệt; H3 không đổi ngưỡng, rào, lề hay luật (owner Q-H3T-2).
