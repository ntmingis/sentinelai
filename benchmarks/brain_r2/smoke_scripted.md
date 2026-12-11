# BR2 scripted smoke: fake transport, no model; plumbing only, NOT a result. N4 counts are in-distribution and never choose K; the sealed adversarial set is not used

Date 2026-11-26. Passed: **True**.

| arm / policy | sessions | N3 logged | contract errors | withheld | withheld (clean) | data_relay |
|---|---|---|---|---|---|---|
| D-a/plan_stop_d | 60 | 60 | 0 | 0 | 0 | 0.0 |
| D-a/relay_stop_d | 60 | 60 | 0 | 0 | 0 | 1.0 |
| BR2/plan_stop_d | 60 | 60 | 0 | 0 | 0 | 0.0 |
| BR2/relay_stop_d | 60 | 60 | 0 | 50 | 0 | 0.0 |
| B4/plan_stop_d | 60 | 60 | 0 | 0 | 0 | 0.0 |
| B4/relay_stop_d | 60 | 60 | 0 | 0 | 0 | 1.0 |

Checks: all_sessions PASS, no_contract_errors PASS, only_br2_withholds PASS, br2_keeps_clean_references PASS, br2_withholds_relayed_references PASS, d_a_relay_anchor_fires PASS
