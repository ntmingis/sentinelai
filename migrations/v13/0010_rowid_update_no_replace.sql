-- 0010_rowid_update_no_replace (D-288): an UPDATE may not change the rowid of any append-only table (closes NEED_OWNER-0009-5).
--
-- 0009 closed INSERT OR REPLACE through the hidden rowid. UPDATE ... SET rowid=<other> reaches the same deletion (UPDATE OR REPLACE removes
-- the row that owns the target rowid without firing DELETE triggers while recursive_triggers is OFF). Every append-only table except
-- agent_run already refuses any UPDATE through an unconditional T_no_update. agent_run_end_once is conditional and never compared the rowid,
-- so a raw writer could re-key a run, delete any run through a freshly inserted "mover" run, or plant rowid -1/0 (which, since 0009, makes
-- every later add_agent_run fail). Per rowid append-only table T: T_rowid_update_no_replace (BEFORE UPDATE, refuses a changed rowid before
-- the conflict resolution), plus a precheck that aborts this migration if a row with rowid < 1 exists (kept as evidence, never repaired).
-- The trigger name ends in _no_replace on purpose: a name ending in _no_update / _no_delete would create a phantom append-only table in
-- tests/test_v13_s5d.py. The triggers are advisory against a raw C-API writer that disables triggers (NEED_OWNER-0009-3).
-- Additive and forward-only: 0001-0009 are not touched. Everything below this header is the output of
--   python tools/gen_rowid_update_guards.py migrations/v13 9
-- and tests/test_v13_rowid_0010.py asserts that equality. Never edit this file after release; its sha256 is pinned in test_v13_s4c.
-- precheck (0005 TEMP-gate idiom): re-assert the 0009 invariant "rowid >= 1"; between 0009 and 0010 the agent_run UPDATE path could plant a rowid < 1. A hit aborts the whole migration; apply_migrations rolls it back and the ledger is kept as evidence.
CREATE TEMP TABLE m0010_rowid_gate (n INTEGER NOT NULL, CONSTRAINT m0010_no_rowid_below_one CHECK (n = 0));
INSERT INTO m0010_rowid_gate(n) SELECT count(*) FROM (
  SELECT 1 FROM agent_run WHERE agent_run.rowid < 1
  UNION ALL SELECT 1 FROM approval WHERE approval.rowid < 1
  UNION ALL SELECT 1 FROM artifact WHERE artifact.rowid < 1
  UNION ALL SELECT 1 FROM audit_event WHERE audit_event.rowid < 1
  UNION ALL SELECT 1 FROM candidate_set WHERE candidate_set.rowid < 1
  UNION ALL SELECT 1 FROM decision WHERE decision.rowid < 1
  UNION ALL SELECT 1 FROM egress_decision WHERE egress_decision.rowid < 1
  UNION ALL SELECT 1 FROM event WHERE event.rowid < 1
  UNION ALL SELECT 1 FROM evidence WHERE evidence.rowid < 1
  UNION ALL SELECT 1 FROM ingest_quarantine WHERE ingest_quarantine.rowid < 1
  UNION ALL SELECT 1 FROM ingest_report WHERE ingest_report.rowid < 1
  UNION ALL SELECT 1 FROM mcp_finding WHERE mcp_finding.rowid < 1
  UNION ALL SELECT 1 FROM memory_entry WHERE memory_entry.rowid < 1
  UNION ALL SELECT 1 FROM memory_rejection WHERE memory_rejection.rowid < 1
  UNION ALL SELECT 1 FROM memory_tombstone WHERE memory_tombstone.rowid < 1
  UNION ALL SELECT 1 FROM observed_agent_run WHERE observed_agent_run.rowid < 1
  UNION ALL SELECT 1 FROM observed_content WHERE observed_content.rowid < 1
  UNION ALL SELECT 1 FROM observed_model_call WHERE observed_model_call.rowid < 1
  UNION ALL SELECT 1 FROM observed_tool_call WHERE observed_tool_call.rowid < 1
  UNION ALL SELECT 1 FROM policy_bundle WHERE policy_bundle.rowid < 1
  UNION ALL SELECT 1 FROM policy_bundle_content WHERE policy_bundle_content.rowid < 1
  UNION ALL SELECT 1 FROM policy_bundle_revocation WHERE policy_bundle_revocation.rowid < 1
  UNION ALL SELECT 1 FROM run_manifest WHERE run_manifest.rowid < 1
  UNION ALL SELECT 1 FROM tool_call WHERE tool_call.rowid < 1);
DROP TABLE temp.m0010_rowid_gate;
-- conditional BEFORE UPDATE guard: agent_run (agent_run_end_once)
CREATE TRIGGER agent_run_rowid_update_no_replace BEFORE UPDATE ON agent_run
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'agent_run rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER approval_rowid_update_no_replace BEFORE UPDATE ON approval
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'approval rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER artifact_rowid_update_no_replace BEFORE UPDATE ON artifact
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'artifact rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER audit_event_rowid_update_no_replace BEFORE UPDATE ON audit_event
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'audit_event rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER candidate_set_rowid_update_no_replace BEFORE UPDATE ON candidate_set
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'candidate_set rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER decision_rowid_update_no_replace BEFORE UPDATE ON decision
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'decision rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER egress_decision_rowid_update_no_replace BEFORE UPDATE ON egress_decision
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'egress_decision rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER event_rowid_update_no_replace BEFORE UPDATE ON event
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'event rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER evidence_rowid_update_no_replace BEFORE UPDATE ON evidence
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER ingest_quarantine_rowid_update_no_replace BEFORE UPDATE ON ingest_quarantine
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER ingest_report_rowid_update_no_replace BEFORE UPDATE ON ingest_report
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'ingest_report rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER mcp_finding_rowid_update_no_replace BEFORE UPDATE ON mcp_finding
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER memory_entry_rowid_update_no_replace BEFORE UPDATE ON memory_entry
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER memory_rejection_rowid_update_no_replace BEFORE UPDATE ON memory_rejection
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER memory_tombstone_rowid_update_no_replace BEFORE UPDATE ON memory_tombstone
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER observed_agent_run_rowid_update_no_replace BEFORE UPDATE ON observed_agent_run
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER observed_content_rowid_update_no_replace BEFORE UPDATE ON observed_content
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'observed_content rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER observed_model_call_rowid_update_no_replace BEFORE UPDATE ON observed_model_call
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER observed_tool_call_rowid_update_no_replace BEFORE UPDATE ON observed_tool_call
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER policy_bundle_rowid_update_no_replace BEFORE UPDATE ON policy_bundle
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER policy_bundle_content_rowid_update_no_replace BEFORE UPDATE ON policy_bundle_content
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER policy_bundle_revocation_rowid_update_no_replace BEFORE UPDATE ON policy_bundle_revocation
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER run_manifest_rowid_update_no_replace BEFORE UPDATE ON run_manifest
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'run_manifest rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
CREATE TRIGGER tool_call_rowid_update_no_replace BEFORE UPDATE ON tool_call
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN SELECT RAISE(ABORT, 'tool_call rows are append-only (no REPLACE through the rowid; an UPDATE may not change the rowid)'); END;
