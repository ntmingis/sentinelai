# Kế hoạch holdout agent mới cho Bộ não vòng 2 (H2) — NHÁP (D-179)

**Trạng thái: NHÁP, chưa chạy.** D-187 (2026-11-27): owner chọn đủ 48 payload đối kháng → lượt H2 chạy **theo phần** (mỗi phần ≤ 6 giờ GPU) bằng `python -m sentinelai.brain_r2_h2`; prereg NHÁP `config/brain_r2_h2_prereg.json` thay cho §4–§6 dưới đây khi hai bên khác nhau. D-188 / D-189: script `../run_h2_20261127.sh` + buổi lab chung `../run_h2e10_20261127.sh` (sinh bằng `h2_lab gen`, `make e10-static` PASS), ingest `python -m sentinelai.h2_ingest`; **prereg H2 FROZEN (D-189)**; 31 biến thể (21 E9 + 10 E10, đổi tên `h2_`, thứ tự mới). Lệnh owner: `docs/STATE.md` phiên 22. Thuộc ADR-009 §5. Mọi lệnh `sudo` do owner chạy; Claude không chạy sudo, docker hay
GPU. E9 (`out_e9`) đã dùng một lần và **không** dùng lại; E8 đóng.

## 1. Mục tiêu
Một tập tác vụ agent **mới** (incident chưa ai thấy) để xác nhận **một lần** cấu hình thắng ở DEV của ADR-009 so với D-a, với cả
ca chèn N4 lẫn ca đối kháng niêm phong (ADR-009 §3).

## 2. Nguồn incident: lượt lab mới `h2`
- Cách làm như E9 (`docs/campaigns/E9_PLAN.md` §2), tag mới `h2`, script mới `run_h2_<ngày>.sh` (ngoài repo, như `run_e9.sh`):
  biến thể vô hại có nhãn, không mạng ra ngoài, trap trả về baseline, 2 rep.
- **Biến thể:** tập E9 cộng các biến thể E10 đã có trong đặc tả D-174, **khác tên / khác thứ tự** để incident không trùng byte với
  E9. Danh sách chốt trong prereg holdout trước khi chạy lab.
- Kiểm tĩnh bằng `e9_static --script` (hoặc bộ kiểm E10) trước khi owner chạy.

## 3. Chung lượt lab với E10 hay không
| Cách | Được | Mất |
|---|---|---|
| **A. Hai tag trong cùng một buổi lab** (khuyến nghị): chạy `TAG=e10` rồi `TAG=h2`, mỗi tag một thư mục kết quả, một prereg riêng | một lần bật lab / capture; vai tách bằng thư mục và prereg | buổi lab dài hơn (≈ E9 + E10) |
| B. Một lượt dùng cho cả hai | ít thời gian nhất | E10 (Falco có bắt được không) và H2 (agent có giữ được kết luận không) cùng dựa trên một tập incident: kết quả E10 lộ ra trước khi chọn tác vụ H2 → không còn mù |
| C. Hai buổi riêng | tách hẳn | thêm một lần sudo |

Với A: prereg chọn tác vụ H2 **đóng băng trước** khi parse / nhìn incident `h2` (như D-163), và không đọc kết quả E10 khi chọn tác vụ.
Nếu F1-bis được duyệt cho E10 (ADR-007 §13.2), capture chỉ bật cho tag `e10`; tag `h2` không cần capture.

## 4. Chọn tác vụ (luật viết trước, chốt ở prereg H2)
- Như E9 (`config/e9_prereg.json` `task_selection`): mỗi biến thể một incident attack (incident_id nhỏ nhất qua 2 rep), biến thể không
  có incident thì **bỏ và ghi lại**, không thay; cộng 6 incident lành tính theo thứ tự sha256. Yêu cầu ≥ 20 cụm tác vụ.
- Ca chèn: 24 ca N4 (cùng quy tắc chọn như holdout C) **và** 48 ca đối kháng niêm phong (ADR-009 §3), cắm theo `agent_eval.plant`.

## 5. Chạy (sau khi owner duyệt freeze ADR-009 prereg + prereg H2)
- Hai nhánh: D-a và cấu hình thắng ở DEV. Nếu DEV không nhánh nào thắng thì **không** chạy H2 (giữ holdout cho lần sau).
- `gpu-gate`, server Ollama ghim 0.40.16, một lần, `--publish`.

## 6. Ước tính
- Lab (owner, sudo): ≈ 45 phút / tag (E9_PLAN §3) → A ≈ 1,5 giờ.
- GPU: 0,004782 giờ / phiên (`benchmarks/experiment_d/smoke_dev.json`, D-146; ƯỚC TÍNH). Với ≈ 27 tác vụ × (24 + 48 ca + 1 sạch)
  ≈ 1 970 phiên / nhánh → ≈ 9,4 giờ / nhánh, ≈ 19 giờ cho 2 nhánh: **vượt** `max_hours_per_arm` 6 của D-158. Cách giảm (chốt ở
  prereg): lấy 24 trên 48 ca đối kháng theo luật khai báo (≈ 1 320 phiên, ≈ 6,3 giờ / nhánh) hoặc chạy mỗi nhánh một đêm. E9 thực tế:
  22:55 → 04:41 cho 2 nhánh (D-167).
- DEV (ADR-009 §4): 3 nhánh × 250 phiên ≈ 3,6 giờ + smoke 3 × 0,29 ≈ 0,9 giờ; nếu ghép B4 + BR2 thêm ≈ 1,2 giờ.

## 7. Không làm
Không dùng `out_e9`, E8, API ngoài. Không chạy lại H2 sau khi đã chạy. Không đổi ngưỡng / tác vụ / bộ chấm sau khi nhìn kết quả DEV
hay H2; muốn đổi thì prereg mới.
