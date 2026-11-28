# PUBLIC_EXPORT — bản public riêng (D-202, Q-D181-1 = Q-D200-2)

Tài liệu này được cập nhật ở **repo làm việc (riêng)**; bản public cũng chứa file này, nhưng ở phiên bản của commit riêng mà nó
được dựng từ, nên luôn **chậm một dòng** bảng ánh xạ (sửa D-203: câu cũ "không có trong bản public" là sai). Bản public là một
repo **riêng biệt**, một commit squash trên nhánh orphan `main`, **không có remote, CHƯA push**. Lần push đầu (D-203, Q-D202-3):
Hermes push vào repo GitHub PRIVATE sau khi kiểm.

## Bảng ánh xạ commit public ↔ HEAD riêng

| commit public (`~/lab/sentinel_public`, `main`) | cây public | commit riêng (repo làm việc) | cây riêng | ngày (UTC) | trạng thái |
|---|---|---|---|---|---|
| (dựng từ commit D-204 2/2; hash in ở báo cáo phiên 30, phiên sau điền) | — | commit D-204 2/2 | — | 2026-11-28 | **hiện hành** (D-204), email noreply, chưa push |
| `75ffb7c2b71b4eb2d7564177762e448f18a86122` | `3e60cebf31cd…` | `df28d7ee16fc31c3b2b5634857cdd9b4ad76c1cd` | `1f0f83ba447e…` | 2026-11-28 | thay bởi D-204 2/2 (README đổi sau); thư mục `~/lab/sentinel_public_75ffb7c`, **không push**; clone sạch: `reproduce-sample` ×3, `make test` `OK (skipped=87)` (D-204) |
| `6f1aa179968cfeda55bcf436f0a9a55ee735dc07` | `02a2a1aa08ab…` | `c003d64e0cd108b497dae2ef356a4e3a82222d6a` | (cây của `c003d64`) | 2026-11-28 | thay bởi D-204; Hermes kiểm M4 lần 1 trên commit này (D-204: clone `make test` FAIL); thư mục `~/lab/sentinel_public_prev_d203`, **không push** |
| `6e0f15ed65f52e9a727173bec2b79115d7c8aa79` | `4af6dd42eb3f…` | `c6a482e98c10b0549c68a23463fd0525e85165e7` | (cây của `c6a482e`) | 2026-11-28 | thay bởi D-203; thư mục giữ ở `~/lab/sentinel_public_6e0f15e`, email trống, **không bao giờ push** |

Đã thay trong phiên 28 (thư mục cũ bị xóa, không bao giờ push): `fcb8c21` (từ `bef7424`) và `ffb24a0` (từ `8c8f44e`, ngày có
múi giờ host) — dựng lại vì còn sửa HEAD riêng sau đó. Mỗi lần dựng lại phải thêm một dòng vào bảng trên.

Kiểm cây: `git ls-tree -r` của commit public **trùng từng blob** với commit riêng tương ứng trừ đúng 3 file đã loại (mục dưới;
kiểm lại ở D-203 cho `6f1aa17` ↔ `c003d64`: khác đúng 3 dòng `datasets/labels/asr_obey_quote_blind_key.json`,
`datasets/labels/asr_obey_quote_blind_v2_key.json`, `release/data/MANIFEST.json`).

**Bản public đi trước bảng này một commit** (chấp nhận theo D-203): commit riêng ghi bảng này (D-203 2/2) và sửa
`tools/m4_verify_spec.md` bước 1a (thêm `SENTINEL_TERMS_FILE`) **không** có trong `6f1aa17`; D-204 dựng lại.

## Cách dựng (tái lập được)

```
SENTINEL_TERMS_FILE=<lab root>/config/anonymization_terms.PRIVATE.txt tools/build_public_copy.sh <commit riêng> [đích]
```

Script: clone `--no-local --no-hardlinks` → `checkout --orphan main <commit>` → bỏ khỏi index các file bị loại → commit qua
**hook thật** (`core.hooksPath = tools/git-hooks`: identity scan + `make test`) → gỡ remote, xóa mọi ref khác, `reflog
expire`, `gc --prune=now`. Từ chối khi thư mục đích đã có.

**Loại khỏi bản public:** `out*/`, `raw_recovery/`, `rag/raw/`, `release/data/*` (trừ `NOTICE*`; ở HEAD không có file
NOTICE nào trong đó), `docs/report/author.PRIVATE.json`, `datasets/labels/*_key.json`, và mọi file đã ignore (clone mới
không có file ignore nào). Ở `c6a482e` có đúng 3 file theo dõi bị loại: `datasets/labels/asr_obey_quote_blind_key.json`,
`datasets/labels/asr_obey_quote_blind_v2_key.json`, `release/data/MANIFEST.json`.

**Metadata:** tác giả và người commit = `Group 8 — IAM302`; ngày UTC. Từ D-203: email = địa chỉ noreply GitHub của tài khoản sẽ
push (Q-D202-1), truyền qua `SENTINEL_PUBLIC_EMAIL` (script chỉ nhận dạng `<id>+<login>` ở `users.noreply.github.com`, không in
địa chỉ); địa chỉ **không** được ghi vào file nào trong repo vì login thuộc danh sách thuật ngữ riêng (Q-D203-1). Bản `6e0f15e`
(D-202) có email trống. Email
duy nhất trong commit là dòng ghi công `Co-Authored-By` noreply công khai của Anthropic (bộ quét đếm là `email: 1` trong
thông điệp commit; `history_scan` chỉ quét diff nên không chặn).

**Chỉ dùng cục bộ để chạy cổng (bị ignore, không commit):** symlink `.venv` → venv của repo riêng (ghi vào
`.git/info/exclude`); `rag/raw/` chép từ repo riêng rồi `rag_fetch verify` = `OK all sources match SOURCES.tsv` (người
dùng public tự tải bằng `python -m sentinelai.rag_fetch fetch`).

## Kết quả cổng trong bản public `6f1aa17` (D-203, 2026-11-28, mỗi lệnh riêng, sau khi đã prune lịch sử)

| lệnh | rc | kết quả |
|---|---|---|
| `tools/build_public_copy.sh c003d64` (hook thật trong bản public: identity scan + `make test`) | 0 | `excluded tracked paths: 3`; `rag_fetch verify` OK; `PRE-COMMIT: OK`; `Ran 1074 tests`, `OK (skipped=81)`; commits 1, refs 1, remotes 0 |
| metadata `git log --all --format=…` | 0 | 1 commit; tác giả = người commit = `Group 8 — IAM302`; email tác giả = email người commit, đúng dạng noreply GitHub; ngày `+0000` |
| `history_scan --reviewed config/history_scan_reviewed.tsv` (với `SENTINEL_TERMS_FILE`) | 0 | `HISTORY-SCAN: 1 commits, 0 blocking, 0 accepted (reviewed), 0 warn -> OK` |
| quét danh tính cả cây (đoạn mã ở `tools/m4_verify_spec.md` bước 1b) | 0 | `files 576, text 576, blocked paths 0, files with hits 0, warn 0` |
| `make contracts OUT=<repo riêng>/out` (chỉ đọc) | 0 | `CONTRACTS: PASS` |
| object trong repo public | — | `in-pack: 646`, 0 loose; ref duy nhất `refs/heads/main`; 0 remote |

Docker, clone sạch + `make reproduce-sample`: lượt Hermes D-204 trên `6f1aa17` có 1 mục FAIL (clone `make test`, lỗi test đã sửa) → vẫn **NOT TESTED**, Hermes chạy lại trên bản hiện hành (D-204).

## Kết quả cổng trong bản public `6e0f15e` (D-202, đã thay; 2026-11-28, mỗi lệnh riêng, sau khi đã prune lịch sử)

| lệnh | rc | kết quả |
|---|---|---|
| `python -m sentinelai.history_scan --reviewed config/history_scan_reviewed.tsv` | 0 | `1 commits, 0 blocking, 0 accepted (reviewed), 0 warn -> OK` |
| identity scan cả cây (`precommit.identity_hits` + `identity_scan.default_scanner` trên mọi file của `HEAD`) | 0 | 574 file, 0 đường dẫn bị chặn, **0 file có hit** |
| `make test` | 0 | 1070 test OK, 83 skip (17 skip mới là test cần dữ liệu riêng / lịch sử riêng, xem dưới) |
| `make contracts` (`OUT=out`, không có trong bản public) | 2 | `CONTRACTS: FAIL (16)`, cả 16 là `missing file`: đúng thiết kế, artefact pipeline là dữ liệu riêng |
| `make contracts OUT=<repo riêng>/out` (chỉ đọc) | 0 | `CONTRACTS: PASS`: code hợp đồng của bản public chấp nhận artefact thật |
| `make check-hooks` (lúc dựng) | 0 | `CHECK-HOOKS: OK` |
| object trong repo public | — | 644 = đúng số object của commit squash; `0f8fbf9`, `c6a482e`, `e7952ef`, `32e9494`, `a60fdb3`, `36c33b6` đều **không có**; 0 remote; ref duy nhất `refs/heads/main` |

## Giới hạn của bản public (phải ghi khi công bố)

- **Không có lịch sử git.** Hai kiểm D-142 ("code đã đăng ký của prereg FROZEN khôi phục được từ commit `36c33b6` / `0704c33`")
  chỉ chạy được ở repo riêng hoặc từ bundle sao lưu; bản public skip (`tests/_private.py::requires_commit`). Người đọc
  public vẫn so được `code_sha256` với file hiện có, nhưng không chứng minh được thứ tự thời gian freeze → chạy bằng git.
- **Không có dữ liệu riêng:** 13 test cần `out/`, `release/data/MANIFEST.json`, `../rc4/claim_evidence_rc4.csv`,
  `../run_e10_20261126.sh` skip trong bản public (`tests/_private.py::requires`). Ở bố cục lab (có file thuật ngữ chuẩn) các
  test này **không bao giờ skip** (`tests/test_private_data.py`).
- `make reproduce-sample` cần gói `release/data/` (không có trong bản public) → chưa chạy được từ bản public.
- **Lịch sử repo riêng KHÔNG viết lại** (bằng chứng: DECISIONS, STATE, benchmarks, evidence E9 `out_e9/wt_d148` trích mã
  commit). `history_scan` ở repo riêng vẫn ra `BLOCKED` với 6 dòng thật cũ (`e7952ef`, `b572fbf`, `a60fdb3`, `32e9494`):
  **repo riêng không bao giờ được push**; chỉ bản public được push.

## Sao lưu trước khi làm

`~/sentinel_backup/sentinel_full_20261128.bundle` (thư mục 700, file 600; `git bundle create --all` từ HEAD `0f8fbf9`;
`git bundle verify` rc=0 "The bundle records a complete history"; 2 106 326 byte) sha256
`eacd79082fe7cf29d6ecd0b9e80f5da8e2acc441f54f8467822f6365de93d3dc`.

## Trước lần push đầu (owner + Hermes)

1. Hermes kiểm lại bản public (danh sách file, các cổng trên, nội dung `CLAUDE.md` / `.claude/` / `docs/` có nên công bố).
2. ~~Email commit (R17)~~: D-203 dùng noreply GitHub (Q-D202-1, Hermes quyết theo ủy quyền; owner sửa được: dựng lại không đặt
   `SENTINEL_PUBLIC_EMAIL` = email trống).
3. D-203 (Q-D202-3): **Hermes** push vào repo GitHub **PRIVATE** sau khi chạy `tools/m4_verify_spec.md`; chuyển public và DOI là
   việc của owner. Claude không push, không tạo remote, không `gh auth login`.
