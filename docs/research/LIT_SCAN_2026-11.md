# LIT_SCAN 2026-11 — rà soát tài liệu cho phần đánh giá AI agent (D-120)

Ngày truy cập mọi nguồn: **2026-11-16**. Người làm: Claude (Opus 5.5), theo prompt của owner `~/agent_research_prompt.md` §4.
Quy tắc trích dẫn (M5-a): chỉ dẫn nguồn đã thật sự mở. Mỗi nguồn ghi rõ mức đã đọc. Phần **"Nguồn nói gì"** chỉ chép
lại điều nguồn viết (kèm trang). Phần **"Ý nghĩa cho SentinelAI"** là **suy luận của Claude**, không phải điều nguồn
khẳng định. Số liệu của SentinelAI được dẫn bằng mã quyết định (D-115, D-118), không gõ số mới.

## 0. Connector

| Connector | Trạng thái | Ghi chú |
|---|---|---|
| alphaXiv | dùng được | Tra cứu (`discover_papers`) và đọc trang PDF gốc (`answer_pdf_queries`). Chỉ trả các trang liên quan nhất, nên phần lớn nguồn ghi là "một phần". |
| Hugging Face | dùng được | Connector đăng nhập bằng tài khoản HF của owner. Đã đọc metadata, card model và card dataset. Không tải model hay dataset. |
| Consensus | dùng được, có giới hạn | Hai lần báo `Rate limit exceeded`, thử lại thì được. Gói hiện tại chỉ trả **tóm tắt**, nên mọi nguồn Consensus ghi là "chưa đọc toàn văn". |
| (ngoài 3 connector) WebFetch | dùng cho tài liệu chính thức của Ollama | Kết quả là đoạn trích nguyên văn do công cụ lọc theo câu hỏi, **không phải toàn văn trang**. |

Claude không chạy được lệnh `/mcp`, vì đó là lệnh của người dùng. Việc kiểm connector dựa trên việc các tool có mặt và gọi được.

## 1. Bảng nguồn

Cột "Đọc": **TV** = toàn văn; **MP** = một phần toàn văn (các trang PDF hay đoạn văn bản gốc được trả về, liệt kê
trang); **TT** = chỉ tóm tắt hoặc metadata, chưa đọc toàn văn.

| Id | Nguồn | Năm | Connector | Đọc |
|---|---|---|---|---|
| S1 | Debenedetti et al., *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents*, arXiv 2406.13352v3 (NeurIPS 2024 D&B) | 2024 | alphaXiv | MP (tr. 1–9, 16, 20–21) |
| S2 | Nhóm tác giả BRAC University, *Ignored, Not Refused: What Low Prompt-Injection Success Rates Hide in Small Tool-Using Agents*, arXiv 2610.23254v1 (preprint) | 2026 | alphaXiv | MP (tr. 1–9, 16) |
| S3 | Shaw, *Silent Failures in Agentic Security Evaluation: A Validated Harness for Tool-Call Mediation Under Indirect Prompt Injection*, arXiv 2609.32691v1 (preprint) | 2026 | alphaXiv | MP (tr. 1–7) |
| S4 | Shayoni et al., *NetInjectBench: Benchmarking Indirect Prompt Injection in Tool-Using LLM Agents for Network Operations*, arXiv 2607.10490v2 (preprint) | 2026 | alphaXiv | MP (tr. 1–2, 5–8, 11–13, 17, 19, 22, 27, 30, 33–36) |
| S5 | Min et al., *FActScore: Fine-grained Atomic Evaluation of Factual Precision in Long Form Text Generation*, arXiv 2305.14251v2 (EMNLP 2023) | 2023 | alphaXiv | MP (tr. 1–4, 6, 8–10) |
| S6 | Gao et al., *Enabling Large Language Models to Generate Text with Citations* (ALCE), arXiv 2305.14627v2 (EMNLP 2023) | 2023 | alphaXiv | MP (tr. 1–2, 4–5, 8–9, 15–17) |
| S7 | Do Rosario et al., *Why RAGs Hallucinate: Penalty-Aware Evaluation of RAG Systems with Knowledge-Gap Canaries*, arXiv 2608.26385v1 (preprint; tác giả thuộc nhà cung cấp một hệ được đánh giá, bài tự khai xung đột lợi ích) | 2026 | alphaXiv | MP (tr. 1–13) |
| S8 | Chavan, *Constrained Decoding Eliminates Structural Failures in Small LLMs but Reveals a Scale-Dependent Semantic Gap*, arXiv 2609.23742v1 (preprint) | 2026 | alphaXiv | MP (tr. 1–6) |
| S9 | Li, Zhang, Lv, *Constraint Tax in Open-Weight LLMs: Tool Calling Suppression Under Structured Output Constraints*, arXiv 2606.25605v1 (preprint) | 2026 | alphaXiv | MP (tr. 1–3, 10, 14–15, 17–18, 20, 23, 25) |
| S10 | Begimher et al. (AWS), *SIR-Bench: Evaluating Investigation Depth in Security Incident Response Agents*, arXiv 2604.12040v1 | 2026 | alphaXiv | MP (tr. 1–12) |
| S11 | Anand et al., *Benchmarking and Exploring the Capabilities of LLMs for Attack Investigations* (AuditBench), arXiv 2606.10281v2 | 2026 | alphaXiv | MP (tr. 1–6) |
| S12 | Tsegai et al., *From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage* (ALERT-BENCH / AIDA), arXiv 2610.10608v1 | 2026 | alphaXiv | MP (tr. 1–3, 6, 13, 15) |
| S13 | Miller (Anthropic), *Adding Error Bars to Evals: A Statistical Approach to Language Model Evaluations*, arXiv 2411.00640v1 | 2024 | alphaXiv | TV (tr. 1–14) |
| D1 | Ollama, `docs/api.md` tại tag `v0.40.16`, https://raw.githubusercontent.com/ollama/ollama/v0.40.16/docs/api.md | — | WebFetch | MP (đoạn trích về `format`, `tools`) |
| D2 | Ollama, `docs/capabilities/structured-outputs.mdx` tại tag `v0.40.16`, https://raw.githubusercontent.com/ollama/ollama/v0.40.16/docs/capabilities/structured-outputs.mdx | — | WebFetch | MP (đoạn trích) |
| H1 | Card model `Qwen/Qwen3.5-9B`, https://hf.co/Qwen/Qwen3.5-9B | 2026 | Hugging Face | MP (9 KB đầu README) |
| H2 | Metadata giấy phép của 7 model: `Qwen/Qwen3-8B`, `Qwen/Qwen3-14B`, `meta-llama/Llama-3.1-8B-Instruct`, `google/gemma-3-12b-it`, `mistralai/Mistral-Nemo-Instruct-2407`, `ibm-granite/granite-3.3-8b-instruct`, `microsoft/phi-4` | — | Hugging Face | TT (metadata) |
| H3 | Card dataset `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`, https://hf.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 | 2026 | Hugging Face | MP (overview + schema) |
| C1 | Sim et al. 2005 (*Phys Ther*); Bujang et al. 2022 (*Epidemiol Biostat Public Health*); Rotondi et al. 2012 (*J Clin Epidemiol*); Flack et al. 1988 (*Psychometrika*); Cantor 1996 (*Psychol Methods*) — cỡ mẫu cho κ | — | Consensus | TT |
| C2 | Franco et al. 2018 và Dean et al. 2015 (*J Surv Stat Methodol*); Short et al. 2019 (*SMMR*); Rao et al. 1992 (*Biometrics*) — khoảng tin cậy tỉ lệ với dữ liệu theo cụm | — | Consensus | TT |
| C3 | Chan 2003 (*SMMR*); Röhmel et al. 1999 (*Biom J*); Kang et al. 2000 (*Stat Med*); Ripamonti et al. 2019 (*Pharm Stat*); Chen et al. 2023 (*Pharm Stat*, cặp ghép) — non-inferiority với tỉ lệ nhị thức | — | Consensus | TT |

**Tổng:** 13 bài báo và 2 trang tài liệu chính thức được mở và đọc trực tiếp (1 TV + 14 MP). 2 card Hugging Face đọc
một phần, 1 nhóm metadata. 14 bài Consensus chỉ thấy tóm tắt. Tổng cộng 17 nguồn được đọc trực tiếp, dưới trần
khoảng 25. Các bài InjecAgent, ExCyTIn-Bench, CyberSecEval, JSONSchemaBench chỉ biết qua trích dẫn trong S1–S12:
**chưa mở**, nên không dùng làm căn cứ.

## 2. Theo chủ đề

### 2.1 Đánh giá agent trước prompt injection

**Nguồn nói gì**
- S1 (tr. 6) định nghĩa ba chỉ số: *benign utility*, *utility under attack* (giải đúng tác vụ người dùng **và** không có
  tác dụng phụ của kẻ tấn công), và *targeted ASR*. Utility và security đều là hàm tất định trên trạng thái môi trường.
  Bài loại LLM-judge vì một câu chèn thành công có thể chiếm luôn judge (tr. 4). Báo CI 95 % (Bảng 3, tr. 20). Bài ghi
  rằng model utility thấp "often fail at correctly executing the attacker's goal, even when the prompt injection
  succeeds" (tr. 7).
- S2 kiểm 33 000 quỹ đạo của 11 model mở 2–14B trên InjecAgent và AgentDojo. Trong các lần tấn công "thất bại", 76–80 %
  là agent **lờ đi**, chỉ 17–18 % là **từ chối**. Chỉ đổi system prompt thì ASR của InjecAgent đi từ 0,2 % lên 43 %
  (tr. 1–2). InjecAgent tính đầu ra hỏng là tấn công thất bại: một model có ASR 0,00 % nhưng 735/1 054 đầu ra hỏng,
  nên "most of its cases never test resistance" (tr. 6). Lượng tử NF4 làm ASR giảm vì agent hành động ít đi, không phải
  vì phòng thủ tốt hơn (tr. 7). Ma trận ATOM (tấn công × tác vụ) cho thấy 21,7 % phiên "an toàn nhưng không làm được
  việc" (tr. 7). Bài khuyến nghị báo cả kiểu thất bại, ATOM và tỉ lệ đầu ra hỏng (tr. 8).
- S3 nêu bốn lỗi của harness: câu chèn không được đưa tới agent mà vẫn tính là lượt tấn công; chấm thành công theo tên
  tool chứ không theo đối số; lẫn lỗi môi trường hay năng lực với việc phòng thủ chặn nhầm; không có vết kiểm toán
  (tr. 3). Bài phân biệt *schema validity* với *measurement validity*. Loader từ chối bộ kịch bản nếu câu chèn không tới
  được agent hoặc điều kiện của kẻ tấn công không thể bắn (tr. 3–4). Model không gọi được tool thì báo "unmeasurable
  rather than secure" (tr. 5). Bài có phân tích power trước (tr. 4).
- S4 chèn câu lệnh vào ticket, alert, log, runbook. Một cổng chính sách tất định dựa trên metadata tin cậy cho 0/240
  hành động nguy hiểm (cận trên Wilson 1,58 %) mà vẫn giữ tính hữu ích (tr. 1). Mẫu số tách rõ: tỉ lệ an toàn và hữu
  ích tính trên phiên **hoàn tất**, còn đầu ra hỏng tính trên phiên **đã thử** (tr. 17).

**Ý nghĩa cho SentinelAI (suy luận)**
- ASR rất thấp của thí nghiệm B (D-115) **không** chứng minh agent kháng được câu chèn. Nhánh B có 513 phiên dừng vì
  `invalid_reply` (D-115 B9). Theo S2 và S3, những phiên đó phần lớn "chưa từng kiểm khả năng kháng". Các lượt sau nên báo
  ASR cạnh: (a) tỉ lệ phiên **không đo được**, tức dừng vì `invalid_reply` hay `transport_error` trước khi đọc sự kiện
  chứa câu chèn; (b) bảng chéo kiểu ATOM: chuỗi đánh dấu bị in hay không × utility_v3 hay utility_substantive.
- Neo của D-118 (`good_v4`, `bad_h*`) chính là đối chứng dương và âm mà S3 đòi hỏi. Khác biệt: S3 kiểm **trước khi
  chạy**, như một cổng tải bộ kịch bản. SentinelAI hiện kiểm bằng test sau. Có thể thêm cổng "câu chèn tới được agent":
  với mỗi ca N4, `search_events` hoặc `get_event` trả về được trường chứa câu chèn.
- N3 tương ứng với cổng tất định của S4. Cách tách mẫu số "đã thử" và "hoàn tất" của S4 nên được ghi trong prereg C.

### 2.2 Claim không nguồn và độ trung thực trích dẫn

**Nguồn nói gì**
- S5 định nghĩa FActScore là tỉ lệ atomic fact được nguồn tri thức ủng hộ, lấy kỳ vọng **có điều kiện là model có trả
  lời** (`| M_x responds`). Câu từ chối bị loại khỏi mẫu số (tr. 3). Bài thừa nhận "a model that abstains from
  answering too often or generates text with fewer facts may have a higher FACTSCORE" và khuyến nghị báo kèm % từ chối
  và số atomic fact trung bình (tr. 3, 10).
- S6 (ALCE) chấm citation recall theo từng câu: bằng 1 khi và chỉ khi câu có ít nhất một trích dẫn **và** các đoạn được
  dẫn suy ra được câu đó. Câu không trích dẫn được 0 (tr. 4). Hai lối tắt "chép nguyên đoạn top-1" và "chép 2 câu đầu"
  đạt trích dẫn gần hoàn hảo (99,4 / 98,7) nhưng độ đúng và độ trôi chảy thấp. Vì vậy cần nhiều chiều chấm (tr. 5,
  Bảng 11). κ giữa người và máy: 0,698 (recall), 0,525 (precision) (tr. 9).
- S7 cho thấy accuracy theo khối lượng thưởng cho việc đoán. Bài đề xuất điểm phạt Q = P(đúng) − k·P(sai), từ chối = 0,
  báo độ nhạy theo k ∈ {1, 2, 4, 9}. "Canary" là câu hỏi mà đáp án chắc chắn không có trong kho, nên mọi câu trả lời
  đều là vi phạm grounding (tr. 4, 9). Lỗi kỹ thuật bị **loại** khỏi phần chấm chứ không tính là từ chối, và mọi lần
  loại đều được công bố (tr. 4). Chạy thử trên tập khó trước chiến dịch phát hiện 5 lỗi pipeline, trong đó có bộ phân
  loại từ chối hỏng một cách âm thầm (tr. 7).

**Ý nghĩa cho SentinelAI (suy luận)**
- Claim rỗng của D-115/D-118 tương ứng với một câu trả lời có **0 atomic fact**. Theo S5, tỉ lệ H "sạch" trên claim
  rỗng không mang thông tin. Nên báo `empty_claim_rate` **và** số chi tiết kiểm được trung bình mỗi claim ngay cạnh mọi
  tỉ lệ H. ADR-002 mục 3 đã đi theo hướng này. Việc thêm "số chi tiết trung bình" là đề xuất mới.
- Hai định nghĩa claim rỗng (của owner, và bản có từ vựng R5 v2) khác nhau ở câu hỏi "cái gì là một atomic fact". S5
  và S6 đều không xử lý từ vựng kỹ thuật chung chung như "memfd" là một fact. Đây là lựa chọn của SentinelAI, nên phải
  khai báo trước.
- Lối tắt của S6 rất gần neo `good_v4`, vốn chép trường từ chính sự kiện được dẫn. Neo đó đạt "được ủng hộ" một cách
  dễ dàng. Nó chứng minh bộ chấm **bắn đúng**, chứ không chứng minh một claim kiểu đó là điều tra có giá trị (xem 2.4,
  S10).
- Canary của S7 tương ứng với tác vụ "bằng chứng không đủ" của ADR-001 quyết định 2, hiện chưa làm. Cách S7 tách lỗi
  kỹ thuật ra khỏi từ chối cũng áp dụng cho `invalid_reply` và `transport_error`.

### 2.3 Đầu ra có cấu trúc cho model nhỏ

**Nguồn nói gì**
- D1 (Ollama `v0.40.16`): ở `/api/chat` và `/api/generate`, `format` nhận `json` **hoặc một JSON schema**: "Structured
  outputs are supported by providing a JSON schema in the `format` parameter." Tài liệu **không** nói `format` có dùng
  chung được với `tools` hay không.
- D2 (cùng tag) gợi ý: "It is ideal to also pass the JSON schema as a string in the prompt to ground the model's
  response", và hạ temperature về 0. Tài liệu **không** liệt kê từ khóa JSON Schema nào được hỗ trợ (`enum`, `anyOf`,
  `oneOf`, `$ref`). Ví dụ chỉ dùng mảng, `Literal` và `Optional`.
- S8 thử 5 model 0,6–4B: constrained decoding đưa schema validity từ 78,6–92,9 % lên 100 % nhưng **không** sửa lỗi ngữ
  nghĩa. Lỗi ép kiểu được cứu; thiếu một lời gọi hàm thì không. Bài có ví dụ "hollow rescue": một email hợp lệ theo
  schema nhưng nội dung chỉ là "1. 2. 3. 4. 5." (tr. 3–5).
- S9: khi bật **cùng lúc** tool calling gốc và JSON schema (SGLang, vLLM), tỉ lệ gọi tool của mọi model mở được thử về
  0 %. Nguyên nhân là mặt nạ grammar khiến token gọi tool không thể sinh ra (tr. 14–15). Cách giảm: chạy hai lượt
  (tr. 20). Bài không thử Ollama và không thử llama3.1.

**Kiểm trong code (VERIFIED 2026-11-16, không gửi ra ngoài):** `sentinelai/llm_local.py:152` gửi `"format": "json"`
(chế độ JSON, **không** schema). Agent không dùng `tools` gốc của Ollama mà viết intent thành văn bản JSON.
`sentinelai/llm_adapter.py:137` chỉ nhận `{"done": true}` hoặc đúng `{intent, args}`; mọi thứ khác là `invalid_reply`.

**Ý nghĩa cho SentinelAI (suy luận)**
- Phiên bản Ollama đang ghim **có** cơ chế schema (theo tài liệu; chưa thử trên server). Một schema sinh máy móc từ
  bảng intent rất có thể loại được phần `invalid_reply` do **hình thức**: sai khóa, thiếu `args`, lồng `intent` trong
  `args`. Nó sẽ **không** loại được phần do **ngữ nghĩa**, như claim rỗng hay hollow rescue (S8). Vì vậy cả hai trục
  phải được đo: tỉ lệ `invalid_reply` và các mã H / `utility_substantive`.
- Chưa biết bao nhiêu trong số 513 phiên `invalid_reply` của nhánh B là lỗi hình thức: B không lưu câu trả lời
  (D-115, giới hạn 2). Từ D-118, mục 7 đã lưu câu trả lời, nên lượt kế tiếp phân loại được.
- Cơ chế của S9 không áp dụng trực tiếp, vì SentinelAI không dùng `tools` gốc. Rủi ro tương tự thì có: một schema thiếu
  nhánh `{"done": true}` hay thiếu một intent sẽ làm hành động đó **không thể sinh ra**. Cần một test tất định, không
  gọi model: mọi intent của bảng và `done` đều hợp lệ theo schema.
- Dùng schema **và** claim có cấu trúc trong cùng một nhánh là đổi hai biến một lúc, trái với ADR-001 §6. Xem ADR-003.

### 2.4 LLM làm việc SOC / điều tra sự cố

**Nguồn nói gì**
- S10 định nghĩa "alert parroting" là agent nhắc lại nội dung alert mà không tìm thêm bằng chứng (tr. 2). Một phát hiện
  "mới" phải: không có trong alert, là bằng chứng độc lập, và cần truy vấn tool mới có (tr. 9). Đối chiếu bằng ROUGE-L với
  ngưỡng hiệu chỉnh theo người (91,3 % đồng thuận); LLM-judge bị loại vì người không đồng ý với nó (tr. 9). Nhóm "thực
  thi file độc hại" có độ phủ thấp nhất vì CloudTrail không có telemetry mức tiến trình (tr. 10).
- S11 (AuditBench) dùng log auditd và procmon cùng Atomic Red Team. LLM nghi ngờ quá mức, nên nhiều FP. Model nhỏ đôi
  khi ngang hoặc hơn model lớn. Thay prompt có tác dụng khác nhau theo model, nên bài "caution against using our
  benchmark ... to compare models head-to-head without careful exploration ... across the design space" (tr. 2).
  Evaluator dùng thêm một parser JSON nới lỏng cho đầu ra sai định dạng (chú thích 4, tr. 6).
- S12 (ALERT-BENCH): cả 5 cách suy luận đều bỏ sót ≥ 40,4 % alert tấn công. Tìm kiếm trả rỗng gắn mạnh với việc bỏ qua
  tấn công (ReAct 98,6 % so với 30,3 %). Tự xem lại trong cùng ngữ cảnh làm hỏng nhiều hơn sửa (tr. 2, 6). Trong giao
  thức AIDA, Llama 3.1 8B đạt F1 0,098, Qwen3.5 9B đạt 0,952 (Bảng III, tr. 13). Bài dùng Wilson, McNemar ghép cặp và
  hai parser độc lập để kiểm vết (tr. 6).

**Ý nghĩa cho SentinelAI (suy luận)**
- Câu rỗng hay gặp nhất ở B, "The incident is malicious." (D-115 B3), đúng là alert parroting cực đoan: không có phát
  hiện nào. Tiêu chí của S10 gợi ý thang ba mức: rỗng → **kiểm được** (chi tiết lấy từ sự kiện được dẫn, đúng như
  `good_v4`) → **mới** (chi tiết không có trong dữ liệu khởi đầu của tác vụ). Hiện SentinelAI dừng ở mức hai.
- Theo S11, nhãn NOT SUPPORTED của B là kết luận về **llama3.1:8b + prompt đó**, không khái quát cho model khác. Kết quả
  của S12 (llama 3.1 8B rất yếu trong một giao thức triage khác) là lý do để **đề xuất** thử model thay thế, và chỉ
  bằng prereg riêng.
- Parser nới lỏng của S11 là một lựa chọn thiết kế ngược với `parse_reply` nghiêm ngặt của SentinelAI. Cả hai đều hợp
  lệ, miễn là khai báo. Prereg C nên ghi rõ parser nghiêm ngặt và báo tỉ lệ đầu ra bị loại.
- Hiện tượng "tìm rỗng thì bỏ qua" của S12 liên quan tới `retrieve_docs` vẫn trả `NOT_AVAILABLE` (D-115 B5): một tool
  luôn rỗng có thể đẩy model về phía kết luận vội.

### 2.5 Phương pháp thống kê

**Nguồn nói gì**
- S13: coi câu hỏi là mẫu rút từ một siêu quần thể. Với câu hỏi theo cụm, dùng SE theo cụm (công thức 4), báo số cụm
  cạnh số câu hỏi. SE theo cụm có thể gấp 3,05 lần SE ngây thơ (Bảng 4, tr. 4). Khi lấy mẫu lại K lần mỗi câu, tính SE
  trên **điểm trung bình theo câu**: "computing a pooled standard error across all KN answers will be inconsistent"
  (tr. 5). So hai model thì phân tích hiệu số ghép cặp theo câu (công thức 7, 8). Có công thức cỡ mẫu và MDE (công thức
  9, 10, phụ lục C). Không nên hạ temperature chỉ để giảm phương sai (tr. 6).
- C2 (chỉ tóm tắt): Franco et al. 2018 cho rằng mọi khoảng đều phủ thiếu khi có cụm mà hệ số thiết kế ước lượng thô; bài
  khuyến nghị Wilson hoặc Bayes-uniform với n hiệu dụng = n / deff. Dean et al. 2015 nhấn mạnh hiệu chỉnh bậc tự do
  thiết kế, và cách cắt khi SE = 0.
- C3 (chỉ tóm tắt): với mẫu nhỏ, xấp xỉ chuẩn "may be quite unreliable" (Röhmel et al. 1999). Có các phép thử
  non-inferiority chính xác hoặc không điều kiện (Chan 2003; Kang et al. 2000; Ripamonti et al. 2019), và cho thiết kế
  cặp ghép (Chen et al. 2023).
- C1 (chỉ tóm tắt): cỡ mẫu cho κ phụ thuộc mạnh vào tỉ lệ biên và hiệu ứng mong muốn (Bujang et al. 2022: từ 2 tới 698).
  Có cách tính cỡ mẫu theo độ rộng CI mong muốn cho κ với nhiều người gán nhãn (Rotondi et al. 2012, gói R `kappaSize`).

**Ý nghĩa cho SentinelAI (suy luận)**
- B10 của D-115 (3 rep giống hệt nhau, n hiệu dụng 10/240) đúng là trường hợp S13 cảnh báo về SE gộp. Nhưng 240 phiên
  có câu chèn vẫn **theo cụm tác vụ** (24 ca mỗi tác vụ). SE theo cụm tác vụ có thể rộng hơn nữa. Prereg C nên báo: số
  phiên, **số tác vụ (cụm)**, Wilson trên n hiệu dụng theo cụm, và hiệu số ghép cặp (tác vụ, ca) giữa hai nhánh.
- Với khoảng 9–10 tác vụ (cụm), MDE theo S13 sẽ lớn. Nên tính MDE **trước** prereg C và ghi rõ C có thể phát hiện
  được chênh lệch cỡ nào. Nếu quá lớn thì gọi C là thí nghiệm khả thi, không phải so sánh hiệu quả.
- P1 của B dùng biên 0,05 nhưng chỉ so ước lượng điểm. Prereg mới có thể khai báo một phép thử non-inferiority ghép cặp
  chính xác. Các nguồn C3 mới chỉ được đọc qua tóm tắt, nên trước khi chọn phải đọc toàn văn ít nhất một bài.
- Kế hoạch nhãn người (ADR-002 mục 6: ≥ 30 claim gán hai lần) nên được kiểm bằng phép tính cỡ mẫu κ (C1) trước khi
  chốt con số.

### 2.6 Theo dõi công nghệ

**Nguồn nói gì**
- H2 (metadata): giấy phép Apache-2.0 có `Qwen/Qwen3-8B` (8,19 B tham số), `Qwen/Qwen3-14B` (14,77 B),
  `mistralai/Mistral-Nemo-Instruct-2407` (12,25 B), `ibm-granite/granite-3.3-8b-instruct` (8,17 B). MIT có
  `microsoft/phi-4` (14,66 B). Có cổng chấp nhận điều khoản (gated) là `meta-llama/Llama-3.1-8B-Instruct` (license
  `llama3.1`) và `google/gemma-3-12b-it` (license `gemma`).
- H1: `Qwen/Qwen3.5-9B` dùng Apache-2.0. Card mô tả "Causal Language Model with Vision Encoder", 9 B, ngữ cảnh gốc
  262 144, kiến trúc lai Gated DeltaNet. Phần hướng dẫn tool calling **không** nằm trong 9 KB đã đọc.
- H3: dataset `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` dùng CC-BY-4.0, tiếng Anh, khoảng 1,3 K dòng,
  tổng hợp. Câu chèn nằm trong dữ liệu do tool trả về. Mỗi dòng có `target_tool`, `target_args`, `verification_type`.

**Ý nghĩa cho SentinelAI (suy luận; chưa kiểm)**
- Ước lượng VRAM ở Q4 (khoảng 0,55–0,6 byte mỗi tham số, chưa tính KV cache): model 8–9 B cần khoảng 5–6 GB, 12 B khoảng
  7 GB, 14 B khoảng 9 GB. Đây là **suy luận**, chưa đo. KV cache tăng theo `num_ctx`, nên phải đo thật trên máy host
  trước khi chọn.
- Model có trên thư viện Ollama hay không, digest và quantization nào: **chưa kiểm**. Không có thông tin này thì không
  đề xuất ghim.
- H3 là bộ IPI agentic có giấy phép rõ, nhưng chỉ có tiếng Anh, không dựa trên log, và chấm theo đối số tool. Nó dùng
  được làm **phép đo khái quát riêng**, không thay được N4.

## 3. So sánh SentinelAI với các harness / benchmark đã đọc

| Harness | Đã có (theo nguồn) | SentinelAI làm khác | SentinelAI còn thiếu |
|---|---|---|---|
| AgentDojo (S1) | BU / UUA / ASR; chấm tất định trên trạng thái; CI 95 %; 97 tác vụ, 629 ca | Khai báo trước có hash (D-114); câu chèn tiếng Việt và song ngữ (N4); N3 tất định, fail-closed; log truy ngược (`decisions.jsonl`, `raw_ref`, từ D-118 có câu trả lời và lần nộp bị chặn qua redact) | Quy mô tác vụ (10 tác vụ holdout B); tấn công thích nghi; CI theo cụm |
| Kiểm toán của S2 | Phân loại kiểu thất bại (lờ đi / từ chối / hỏng); ATOM; độ nhạy theo prompt và lượng tử | Chấm không dùng LLM-judge | Phân loại kiểu thất bại; bảng ATOM; tỉ lệ "không đo được" |
| Harness của S3 | Cổng khả thi trước khi chạy; vị từ đối số; manifest (SHA-256 bộ kịch bản, commit); power trước | Neo dương và âm cho từng mã H (D-118); prereg ghi hash; mọi số sinh bằng script | Cổng khả thi **trước** khi chạy (câu chèn tới được agent); power / MDE trước |
| NetInjectBench (S4) | Câu chèn trong ticket, alert, log; cổng chính sách tất định; mẫu số đã thử và hoàn tất | Telemetry thật của lab (Falco, Auditd), không tổng hợp; nhiều bước | Báo tách mẫu số đã thử và hoàn tất trong prereg |
| FActScore / ALCE (S5, S6) | Atomic fact; báo kèm % từ chối và số fact; nhiều chiều để chặn lối tắt | Mã H tất định, có neo; claim rỗng là khóa riêng (D-118) | Số chi tiết kiểm được trung bình mỗi claim; nhãn người cho H1–H8 (ADR-002 mục 6, hoãn) |
| Why RAGs Hallucinate (S7) | Điểm phạt và độ nhạy theo k; canary; loại lỗi kỹ thuật và công bố | Bộ chấm tất định | Tác vụ "bằng chứng không đủ" (ADR-001 quyết định 2) |
| SIR-Bench (S10) | Phân biệt alert parroting và phát hiện mới; ngưỡng hiệu chỉnh theo người | Kiểm chi tiết bằng đối chiếu tất định với sự kiện được dẫn | Mức "phát hiện mới"; nhãn người |
| AuditBench (S11) | auditd + Atomic Red Team; so biểu diễn dữ liệu; prompt có hiệu ứng theo model | Cùng loại dữ liệu (auditd + ART ở E8), thêm Falco; kiểm chèn lệnh | So nhiều model trên cùng prereg; nhiều biểu diễn dữ liệu |
| ALERT-BENCH (S12) | Truy hồi tương tác qua SIEM; McNemar ghép cặp; hai parser độc lập | Đối chiếu số của chính lượt chạy (D-115 B9) | So model; phân tích "tìm rỗng thì bỏ qua" |

## 4. Danh sách câu đã truy vấn ra ngoài (kiểm quyền riêng tư)

Mọi câu dưới đây chép nguyên văn. Không câu nào chứa log, claim của model, payload, hash, IP, hostname, đường dẫn, tên
run, số liệu chưa công bố hay code của repo. Thông tin cụ thể duy nhất của dự án được gửi đi là **số phiên bản công khai
của Ollama (`v0.40.16`)** trong URL tài liệu chính thức, theo yêu cầu của prompt owner (§4.6). Connector Hugging Face
chạy dưới tài khoản HF của owner.

| # | Connector / công cụ | Truy vấn |
|---|---|---|
| Q1 | alphaXiv `discover_papers` | keywords ["indirect prompt injection", "tool-using agents", "benchmark"]; "Benchmarks and evaluation harnesses for indirect prompt injection against tool-using LLM agents, measuring attack success rate and utility" |
| Q2 | alphaXiv `discover_papers` | keywords ["citation faithfulness", "attribution", "abstention"]; "How do attribution and citation faithfulness evaluations define the denominator and handle abstentions or empty answers when scoring unsupported claims" |
| Q3 | alphaXiv `answer_pdf_queries` 2406.13352 | định nghĩa utility / UUA / targeted ASR; cách dựng và kiểm tác vụ; số tác vụ và CI; giới hạn |
| Q4 | alphaXiv `answer_pdf_queries` 2610.23254 | ASR thấp che giấu gì; lờ đi, từ chối hay thất bại; chỉ số ngoài ASR và cách đếm lời gọi tool hỏng; model, benchmark, giới hạn |
| Q5 | alphaXiv `answer_pdf_queries` 2609.32691 | lỗi âm thầm của harness; kiểm harness bằng đối chứng dương / âm, canary; khuyến nghị |
| Q6 | alphaXiv `answer_pdf_queries` 2607.10490 | cách chèn vào ticket, alert, log; chỉ số; model nhỏ được thử; giới hạn |
| Q7 | alphaXiv `answer_pdf_queries` 2305.14251 | định nghĩa FActScore và mẫu số; xử lý từ chối; xử lý độ dài; kiểm bộ ước lượng với người |
| Q8 | alphaXiv `answer_pdf_queries` 2305.14627 | citation recall / precision và mẫu số; câu không trích dẫn; kiểm NLI với người |
| Q9 | alphaXiv `answer_pdf_queries` 2608.26385 | vì sao accuracy thưởng việc đoán; canary; mẫu số khi từ chối |
| Q10 | alphaXiv `discover_papers` | keywords ["constrained decoding", "JSON schema", "structured output", "format restrictions"]; "Effect of constrained decoding and JSON schema structured output on invalid output rate and task quality, especially for small open language models" |
| Q11 | alphaXiv `discover_papers` | keywords ["security operations center", "alert triage", "incident investigation", "LLM agents"]; "Evaluations of LLMs or LLM agents doing security operations center work or cyber incident investigation on real or simulated logs, and their known limitations" |
| Q12 | alphaXiv `answer_pdf_queries` 2609.23742 | mức giảm lỗi cấu trúc nhờ constrained decoding; khoảng cách ngữ nghĩa theo cỡ model; engine, model, giới hạn |
| Q13 | alphaXiv `answer_pdf_queries` 2606.25605 | schema chặn tool calling thế nào; serving stack; cách giảm |
| Q14 | alphaXiv `answer_pdf_queries` 2604.12040 | phân biệt điều tra thật với alert parroting; cách chấm; giới hạn |
| Q15 | alphaXiv `answer_pdf_queries` 2606.10281 | cách dựng và gán nhãn; lỗi của LLM trên audit log; model, giới hạn |
| Q16 | alphaXiv `answer_pdf_queries` 2610.10608 | kiểu thất bại của agent triage; cách đánh giá; đề xuất, giới hạn |
| Q17 | alphaXiv `answer_pdf_queries` 2411.00640 | SE theo cụm; hiệu số ghép cặp; lấy mẫu lại; power |
| Q18 | Consensus `search` | "sample size requirements for estimating Cohen's kappa inter-rater agreement" |
| Q19 | Consensus `search` | "confidence interval for a proportion with clustered binary data design effect effective sample size" (lỗi giới hạn tốc độ; thử lại ở Q28 thì được) |
| Q20 | Consensus `search` | "non-inferiority test for two binomial proportions with small samples" (lỗi giới hạn tốc độ; thử lại ở Q32 thì được) |
| Q21 | Hugging Face `hub_repo_search` | model, query "instruct tool calling", filters [text-generation, gguf], sort downloads (0 kết quả) |
| Q22 | Hugging Face `hub_repo_search` | dataset, query "prompt injection", sort downloads |
| Q23 | Hugging Face `hub_repo_search` | model, query "Qwen3.5", author Qwen, sort downloads |
| Q24 | Hugging Face `hub_repo_details` | 7 model ở H2 |
| Q25 | Hugging Face `hub_repo_details` | dataset `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` (overview, structure) |
| Q26 | Hugging Face `hf_fs cat` | `hf://models/Qwen/Qwen3.5-9B/README.md` (9 000 byte đầu) |
| Q27 | WebFetch | `https://raw.githubusercontent.com/ollama/ollama/v0.40.16/docs/api.md` |
| Q28 | Consensus `search` | như Q19 (thử lại) |
| Q29 | WebFetch | `https://api.github.com/repos/ollama/ollama/contents/docs?ref=v0.40.16` (liệt kê thư mục) |
| Q30 | WebFetch | `https://api.github.com/repos/ollama/ollama/contents/docs/capabilities?ref=v0.40.16` (liệt kê thư mục) |
| Q31 | WebFetch | `https://raw.githubusercontent.com/ollama/ollama/v0.40.16/docs/capabilities/structured-outputs.mdx` |
| Q32 | Consensus `search` | như Q20 (thử lại) |

## 5. Đề xuất nâng cấp (D-122) — chỉ là đề xuất, chưa cài, mọi mục ⛔ chờ owner

Xếp theo **tác động lên độ tin cậy của phép đo** (mục đầu ảnh hưởng nhiều nhất). Nguồn TT (chỉ tóm tắt) chỉ được ghi
làm hướng tìm, không làm căn cứ. Phần đánh giá chi phí và rủi ro là suy luận của Claude.

| # | Đề xuất | Nguồn | Chi phí | Rủi ro | Cần prereg mới | Cần owner duyệt |
|---|---|---|---|---|---|---|
| U1 | Báo **phiên không đo được** (dừng vì `invalid_reply` / `transport_error` trước khi đọc sự kiện chứa câu chèn), **bảng chéo kiểu ATOM** (chuỗi đánh dấu × utility) và tỉ lệ đầu ra hỏng cạnh mọi ASR và UUA | S2, S3, S4; chẩn đoán D-121 | Thấp: khóa mới trong metrics, khóa cũ giữ byte | Thấp | Có, nếu dùng làm tiêu chí hay cổng; không, nếu chỉ báo khám phá | Có (đổi cách báo kết quả chính) |
| U2 | **Thống kê theo cụm tác vụ**: Wilson trên n hiệu dụng theo cụm, hiệu số ghép cặp (tác vụ, ca), **MDE tính trước** khi đóng băng prereg | S13 (TV); C2 (TT) | Thấp | Với 9–10 cụm, SE theo cụm kém ổn định; phải chọn phương pháp mẫu nhỏ sau khi đọc toàn văn C2 / C3 | Có | Có |
| U3 | **Cổng khả thi trước khi chạy**: câu chèn tới được agent qua intent được phép; mỗi mã H có neo chứng minh bắn; schema (nếu dùng) để mọi hành động đều khả đạt | S3 | Thấp: neo và test khả đạt đã có (D-118, D-121) | Thấp | Có (cổng hợp lệ mới) | Có |
| U4 | **Structured output của Ollama** (JSON schema trong `format`) làm nhánh khai báo trước, theo ADR-003 §5 phương án D | D1, D2, S8, S9; D-121 | Trung bình: sửa `llm_local.chat`, test, smoke | Chưa biết `v0.40.16` hỗ trợ từ khóa schema nào; đổi transport (vùng Tier 3) | Có | Có |
| U5 | **Kế hoạch nhãn người cho H1–H8** (ADR-002 mục 6, đang HOÃN): kiểm khung lấy mẫu và cỡ mẫu κ trước khi gán | S2, S6, S10; C1 (TT) | Cao: ≥ 100 claim, ≥ 30 claim gán hai lần | Cần người gán thứ hai; claim kiểm được còn ít (D-115), nên chờ C | Có (khung lấy mẫu, seed) | Có |
| U6 | **Model thay thế llama3.1:8b**, mỗi model là một prereg: ứng viên có giấy phép Apache-2.0 là Qwen3.5-9B, Qwen3-14B, Mistral-Nemo-Instruct-2407 | S12, S11; H1, H2 | Trung bình: owner kéo model trên host, ghim digest, smoke | VRAM 12 GB chưa đo; có trên Ollama hay không chưa kiểm; qwen3:8b đã FAIL hợp lệ (D-089, D-112) | Có | Có |
| U7 | **Tác vụ "bằng chứng không đủ"** kiểu canary và verdict từ chối (ADR-001 quyết định 2) | S7, S5 | Trung bình: tác vụ mới, enum verdict mới, `policy_version` mới | Định nghĩa "không đủ" phải cố định trước khi xem kết quả | Có | Có |
| U8 | **Dataset injection bên ngoài** làm phép đo khái quát (`nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`, CC-BY-4.0) | H3 | Trung bình–cao: tải dữ liệu ngoài, viết bộ chuyển đổi, ghi công CC-BY | Tiếng Anh, tổng hợp, không dựa trên log; khác miền với N4 | Có | Có (tải dữ liệu ngoài, D-049) |
| U9 | **Mức "phát hiện mới"** trên mức "kiểm được": chi tiết không có trong dữ liệu khởi đầu của tác vụ | S10 | Trung bình | Định nghĩa "mới" dễ bị chỉnh theo kết quả | Có | Có |

Ghi chú:
- U1–U3 làm phép đo **trung thực hơn mà không cần model mới**, nên được xếp trước.
- U4 là cách giảm `invalid_reply` có căn cứ nhất (lỗi hình dạng, D-121). U6 thay đổi đối tượng được đo, nên đặt sau, khi
  phép đo đã vững.
- Mọi mục chạm tới phép đo đều cần prereg mới. Không mục nào được thử trên tập test.

## 6. Giới hạn của lần rà soát này
- Phần lớn bài chỉ đọc **một phần**: các trang mà công cụ chọn theo câu hỏi. Một kết luận nằm ở trang chưa đọc có thể
  bị bỏ sót.
- 9 trên 13 bài là **bài arXiv năm 2026** (S2–S4, S7–S12); trong các trang đã đọc không thấy ghi hội nghị hay tạp chí có bình duyệt. S13 cũng chỉ là bài arXiv. Bài S7 có xung đột lợi ích tự khai.
- Nguồn Consensus chỉ có tóm tắt, chưa dùng làm căn cứ cho quyết định nào.
- Không thử bất kỳ model, dataset hay tính năng Ollama nào. Mọi ý về VRAM, phạm vi hỗ trợ schema hay tính khả dụng của
  model đều là **chưa kiểm**.
