# Gói dữ liệu phát hành (M4-a) — `release/data/`

Mục đích: người ngoài, **chỉ với gói này + repo**, chạy một lệnh và ra lại mọi số đã báo cáo:

```
make reproduce-sample          # hoặc trong Docker: docker run --rm --network none -v <gói>:/app/release/data:ro sentinelai:1.0.0
```

`reproduce-sample` = kiểm `MANIFEST.json` (SHA-256 từng file) → chép gói sang `$(OUT)/sample` → fit lại Isolation
Forest + baseline từ cửa sổ (`sentinelai.model`, seed cố định) → `evaluate --verify-ref` với cả
`results_TEST-LOOK-2.json` và `results_TEST-LOOK-1r.json`. Kết quả 2026-11-13 trên máy lab:
**`VERIFY: REPRODUCED all reference subsets` ×2, 14 giây** (Docker: NOT TESTED — cần sudo).
Đây là tính lại số đã báo cáo, không phải lần mở test mới: không ghi `benchmarks/history.csv`.

## Vì sao là bộ dẫn xuất ĐẦY ĐỦ, không phải một mẫu con
Mọi số trong báo cáo (recall, FP, PR-AUC, CI bootstrap, bảng E8) tính trên toàn bộ cửa sổ; một mẫu con không thể
ra lại đúng các số đó. Bộ cửa sổ đầy đủ chỉ ~14.5 MB, nên "tập mẫu" = **toàn bộ dữ liệu dẫn xuất, không có event
thô**. Không chạy lại được các bước parse → timeline → ground truth → features từ gói này (cần telemetry thô của
lab, không phát hành); các bước đó được kiểm bằng `make verify` trên máy lab.

## Có gì trong gói (sinh bằng `make release-data`)
| File | Nội dung | Đã bỏ / đổi |
|---|---|---|
| `features/windows.csv` | 4831 cửa sổ: feature + nhãn + meta Falco | container id → `C0001…` (theo thứ tự id gốc) |
| `split/split.csv`, `split/split_manifest.json` | vai trò train/val/dev/test/excluded | như trên |
| `timeline/falco_anchors.jsonl` | mỗi alert Falco: `run_id, ts_ns, priority, scope, incident_id` | bỏ tên rule, output, proc, audit id; alert trong container không có cửa sổ → `container:outside-windows` |
| `ground_truth/incident_labels.csv` | `incident_id, run_id, label` | bỏ scope, trial, link |
| `ground_truth/trials.csv` | trial: kỹ thuật, họ, novelty, nhãn, rep, thời gian, incident liên kết | bỏ `token`, `container_name`, `expected_scope` |
| `ground_truth/event_labels.tsv`, `features/window_events.tsv` | chỉ event **attack** (id = hash nội dung) | bỏ mọi event harness/benign |
| `events_auditd.jsonl` | chỉ event attack, rút còn `{"event_id", "ts_ns"}` | bỏ cmdline, đường dẫn, user, … |
| `MANIFEST.json` (git **tracked**) | SHA-256, số dòng, kích thước từng file; version; SHA-256 `split.csv` nguồn | — |

Bảng ánh xạ container id → nhãn chỉ nằm ở `out/release/cid_mapping.PRIVATE.json` (0600, không vào gói, không vào git).
Gói (`release/data/*`) bị git-ignore, chỉ `MANIFEST.json` được theo dõi; `.dockerignore` loại gói khỏi image
(dữ liệu luôn mount riêng).

## Kiểm danh tính (`make release-data` → `release_pkg scan`, 2026-11-13)
Quét từng dòng của cả 10 file (102 373 dòng): `residual` của `redact` (24 từ khoá trong
`../config/anonymization_terms.PRIVATE.txt` + hostname/user của máy, email, IPv4 công khai, đường dẫn home, mẫu
secret) = **0**; mẫu `container:<12 hex>` = **0**; id container gốc = **0** → **CLEAN**. Scan chỉ báo "clean" khi
có bảng ánh xạ để đối chiếu (thiếu → không bao giờ clean).

## Giới hạn
- Gói vẫn chứa: `run_id` (ngày giờ + tag thí nghiệm), mốc thời gian ns của event attack và alert, tên kỹ thuật,
  tên rule Falco trong `meta_falco_rules`. Không phải định danh người/máy, nhưng lộ lịch chạy lab — CẦN NGƯỜI XÁC NHẬN
  là chấp nhận được khi công bố.
- Gói chứa cả cửa sổ test: tất yếu với một benchmark; test đã mở 2 lần (TEST-LOOK-1/1r, -2).
- Giấy phép dữ liệu: CC-BY-4.0 (owner, D-099); gói kèm `LICENSE-DATA`, `NOTICE-DATA.md` và `LICENSES/ATTACK_MITRE_LICENSE.txt` (điều khoản MITRE ATT&CK nguyên văn, vì nhãn chứa mã kỹ thuật ATT&CK).
- Docker: NOT TESTED.
