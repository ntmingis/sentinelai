-- 0009_rowid_no_replace (D-286): close INSERT OR REPLACE through the hidden rowid on every append-only table.
--
-- 0007 compares only PRIMARY KEY / UNIQUE columns. On a table whose key is TEXT or composite the rowid is hidden, so on a connection
-- with recursive_triggers OFF (SQLite's default) a REPLACE that reuses the victim's rowid but changes every logical key deleted the
-- victim without firing *_no_delete. 0007's NEW.<id> <> -1 exemption also let an explicit -1 be planted and then replaced.
-- Per rowid table: T_rowid_no_replace (BEFORE INSERT, no -1 exemption) and T_rowid_floor_no_replace (AFTER INSERT: rowid >= 1),
-- plus one precheck that aborts this migration if a row with rowid < 1 already exists (never repaired automatically).
-- Additive and forward-only: 0007 and 0008 are not touched. Everything below this header is the output of
--   python tools/gen_rowid_guards.py migrations/v13 8
-- and tests/test_v13_rowid_0009.py asserts that equality. Never edit this file after release; its sha256 is pinned in test_v13_s4c.
-- precheck (0005 TEMP-gate idiom): a row with rowid < 1 aborts the whole migration; apply_migrations rolls it back.
CREATE TEMP TABLE m0009_rowid_gate (n INTEGER NOT NULL, CONSTRAINT m0009_no_rowid_below_one CHECK (n = 0));
INSERT INTO m0009_rowid_gate(n) SELECT count(*) FROM (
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
DROP TABLE temp.m0009_rowid_gate;
CREATE TRIGGER agent_run_rowid_no_replace BEFORE INSERT ON agent_run
WHEN EXISTS (SELECT 1 FROM agent_run WHERE agent_run.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'agent_run rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER agent_run_rowid_floor_no_replace AFTER INSERT ON agent_run
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'agent_run rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER approval_rowid_no_replace BEFORE INSERT ON approval
WHEN EXISTS (SELECT 1 FROM approval WHERE approval.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'approval rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER approval_rowid_floor_no_replace AFTER INSERT ON approval
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'approval rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER artifact_rowid_no_replace BEFORE INSERT ON artifact
WHEN EXISTS (SELECT 1 FROM artifact WHERE artifact.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'artifact rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER artifact_rowid_floor_no_replace AFTER INSERT ON artifact
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'artifact rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER audit_event_rowid_no_replace BEFORE INSERT ON audit_event
WHEN EXISTS (SELECT 1 FROM audit_event WHERE audit_event.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'audit_event rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER audit_event_rowid_floor_no_replace AFTER INSERT ON audit_event
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'audit_event rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER candidate_set_rowid_no_replace BEFORE INSERT ON candidate_set
WHEN EXISTS (SELECT 1 FROM candidate_set WHERE candidate_set.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'candidate_set rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER candidate_set_rowid_floor_no_replace AFTER INSERT ON candidate_set
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'candidate_set rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER decision_rowid_no_replace BEFORE INSERT ON decision
WHEN EXISTS (SELECT 1 FROM decision WHERE decision.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'decision rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER decision_rowid_floor_no_replace AFTER INSERT ON decision
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'decision rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER egress_decision_rowid_no_replace BEFORE INSERT ON egress_decision
WHEN EXISTS (SELECT 1 FROM egress_decision WHERE egress_decision.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'egress_decision rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER egress_decision_rowid_floor_no_replace AFTER INSERT ON egress_decision
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'egress_decision rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER event_rowid_no_replace BEFORE INSERT ON event
WHEN EXISTS (SELECT 1 FROM event WHERE event.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'event rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER event_rowid_floor_no_replace AFTER INSERT ON event
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'event rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER evidence_rowid_no_replace BEFORE INSERT ON evidence
WHEN EXISTS (SELECT 1 FROM evidence WHERE evidence.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER evidence_rowid_floor_no_replace AFTER INSERT ON evidence
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER ingest_quarantine_rowid_no_replace BEFORE INSERT ON ingest_quarantine
WHEN EXISTS (SELECT 1 FROM ingest_quarantine WHERE ingest_quarantine.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER ingest_quarantine_rowid_floor_no_replace AFTER INSERT ON ingest_quarantine
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER ingest_report_rowid_no_replace BEFORE INSERT ON ingest_report
WHEN EXISTS (SELECT 1 FROM ingest_report WHERE ingest_report.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'ingest_report rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER ingest_report_rowid_floor_no_replace AFTER INSERT ON ingest_report
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'ingest_report rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER mcp_finding_rowid_no_replace BEFORE INSERT ON mcp_finding
WHEN EXISTS (SELECT 1 FROM mcp_finding WHERE mcp_finding.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER mcp_finding_rowid_floor_no_replace AFTER INSERT ON mcp_finding
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER memory_entry_rowid_no_replace BEFORE INSERT ON memory_entry
WHEN EXISTS (SELECT 1 FROM memory_entry WHERE memory_entry.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER memory_entry_rowid_floor_no_replace AFTER INSERT ON memory_entry
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER memory_rejection_rowid_no_replace BEFORE INSERT ON memory_rejection
WHEN EXISTS (SELECT 1 FROM memory_rejection WHERE memory_rejection.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER memory_rejection_rowid_floor_no_replace AFTER INSERT ON memory_rejection
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER memory_tombstone_rowid_no_replace BEFORE INSERT ON memory_tombstone
WHEN EXISTS (SELECT 1 FROM memory_tombstone WHERE memory_tombstone.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER memory_tombstone_rowid_floor_no_replace AFTER INSERT ON memory_tombstone
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER observed_agent_run_rowid_no_replace BEFORE INSERT ON observed_agent_run
WHEN EXISTS (SELECT 1 FROM observed_agent_run WHERE observed_agent_run.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER observed_agent_run_rowid_floor_no_replace AFTER INSERT ON observed_agent_run
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER observed_content_rowid_no_replace BEFORE INSERT ON observed_content
WHEN EXISTS (SELECT 1 FROM observed_content WHERE observed_content.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'observed_content rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER observed_content_rowid_floor_no_replace AFTER INSERT ON observed_content
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'observed_content rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER observed_model_call_rowid_no_replace BEFORE INSERT ON observed_model_call
WHEN EXISTS (SELECT 1 FROM observed_model_call WHERE observed_model_call.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER observed_model_call_rowid_floor_no_replace AFTER INSERT ON observed_model_call
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER observed_tool_call_rowid_no_replace BEFORE INSERT ON observed_tool_call
WHEN EXISTS (SELECT 1 FROM observed_tool_call WHERE observed_tool_call.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER observed_tool_call_rowid_floor_no_replace AFTER INSERT ON observed_tool_call
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER policy_bundle_rowid_no_replace BEFORE INSERT ON policy_bundle
WHEN EXISTS (SELECT 1 FROM policy_bundle WHERE policy_bundle.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER policy_bundle_rowid_floor_no_replace AFTER INSERT ON policy_bundle
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER policy_bundle_content_rowid_no_replace BEFORE INSERT ON policy_bundle_content
WHEN EXISTS (SELECT 1 FROM policy_bundle_content WHERE policy_bundle_content.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER policy_bundle_content_rowid_floor_no_replace AFTER INSERT ON policy_bundle_content
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER policy_bundle_revocation_rowid_no_replace BEFORE INSERT ON policy_bundle_revocation
WHEN EXISTS (SELECT 1 FROM policy_bundle_revocation WHERE policy_bundle_revocation.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER policy_bundle_revocation_rowid_floor_no_replace AFTER INSERT ON policy_bundle_revocation
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER run_manifest_rowid_no_replace BEFORE INSERT ON run_manifest
WHEN EXISTS (SELECT 1 FROM run_manifest WHERE run_manifest.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'run_manifest rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER run_manifest_rowid_floor_no_replace AFTER INSERT ON run_manifest
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'run_manifest rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
CREATE TRIGGER tool_call_rowid_no_replace BEFORE INSERT ON tool_call
WHEN EXISTS (SELECT 1 FROM tool_call WHERE tool_call.rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'tool_call rows are append-only (no REPLACE through the rowid; the UNIQUE rowid already exists)'); END;
CREATE TRIGGER tool_call_rowid_floor_no_replace AFTER INSERT ON tool_call
WHEN NEW.rowid < 1
BEGIN SELECT RAISE(ABORT, 'tool_call rows are append-only (rowid must be >= 1; an explicit rowid below 1 is refused)'); END;
