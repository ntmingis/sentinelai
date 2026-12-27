-- v1.3 Sprint 5d migration 0007 (D-285; forward-only; never edit after release: its sha256 is recorded).
-- Closes the INSERT OR REPLACE bypass found by the independent review (Opus, P1): on a connection with
-- PRAGMA recursive_triggers=OFF (SQLite's default) REPLACE deletes the conflicting row WITHOUT firing the *_no_delete
-- trigger, so any writer of the file could overwrite an "append-only" row in place.
-- One BEFORE INSERT trigger per table that carries a *_no_update / *_no_delete trigger refuses a row whose primary key or
-- any UNIQUE key already exists. Generated from sqlite_master (tools/gen_replace_guards.py), never hand-listed; the test
-- suite re-derives the table list and fails if a table with an append-only trigger has no guard.
-- NEW.<id> = -1 is what a BEFORE INSERT trigger sees for an auto-assigned INTEGER PRIMARY KEY, so it is not compared.

CREATE TRIGGER agent_run_no_replace BEFORE INSERT ON agent_run
WHEN EXISTS (SELECT 1 FROM agent_run WHERE (agent_run.run_id = NEW.run_id))
BEGIN SELECT RAISE(ABORT, 'agent_run rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER artifact_no_replace BEFORE INSERT ON artifact
WHEN EXISTS (SELECT 1 FROM artifact WHERE (artifact.sha256 = NEW.sha256) OR (artifact.artifact_id = NEW.artifact_id))
BEGIN SELECT RAISE(ABORT, 'artifact rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER audit_event_no_replace BEFORE INSERT ON audit_event
WHEN EXISTS (SELECT 1 FROM audit_event WHERE (NEW.audit_id <> -1 AND audit_event.audit_id = NEW.audit_id) OR (audit_event.entry_hash = NEW.entry_hash))
BEGIN SELECT RAISE(ABORT, 'audit_event rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER candidate_set_no_replace BEFORE INSERT ON candidate_set
WHEN EXISTS (SELECT 1 FROM candidate_set WHERE (candidate_set.candidate_set_id = NEW.candidate_set_id))
BEGIN SELECT RAISE(ABORT, 'candidate_set rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER decision_no_replace BEFORE INSERT ON decision
WHEN EXISTS (SELECT 1 FROM decision WHERE (decision.decision_id = NEW.decision_id))
BEGIN SELECT RAISE(ABORT, 'decision rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER egress_decision_no_replace BEFORE INSERT ON egress_decision
WHEN EXISTS (SELECT 1 FROM egress_decision WHERE (NEW.egress_id <> -1 AND egress_decision.egress_id = NEW.egress_id))
BEGIN SELECT RAISE(ABORT, 'egress_decision rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER event_no_replace BEFORE INSERT ON event
WHEN EXISTS (SELECT 1 FROM event WHERE (event.event_id = NEW.event_id))
BEGIN SELECT RAISE(ABORT, 'event rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER evidence_no_replace BEFORE INSERT ON evidence
WHEN EXISTS (SELECT 1 FROM evidence WHERE (evidence.evidence_id = NEW.evidence_id))
BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER ingest_quarantine_no_replace BEFORE INSERT ON ingest_quarantine
WHEN EXISTS (SELECT 1 FROM ingest_quarantine WHERE (NEW.quarantine_id <> -1 AND ingest_quarantine.quarantine_id = NEW.quarantine_id) OR (ingest_quarantine.artifact_id = NEW.artifact_id AND ingest_quarantine.adapter = NEW.adapter AND ingest_quarantine.locator = NEW.locator))
BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER ingest_report_no_replace BEFORE INSERT ON ingest_report
WHEN EXISTS (SELECT 1 FROM ingest_report WHERE (NEW.report_id <> -1 AND ingest_report.report_id = NEW.report_id) OR (ingest_report.artifact_id = NEW.artifact_id AND ingest_report.adapter = NEW.adapter))
BEGIN SELECT RAISE(ABORT, 'ingest_report rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER mcp_finding_no_replace BEFORE INSERT ON mcp_finding
WHEN EXISTS (SELECT 1 FROM mcp_finding WHERE (NEW.finding_id <> -1 AND mcp_finding.finding_id = NEW.finding_id) OR (mcp_finding.inventory_artifact_id = NEW.inventory_artifact_id AND mcp_finding.server_token = NEW.server_token AND mcp_finding.code = NEW.code))
BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER memory_entry_no_replace BEFORE INSERT ON memory_entry
WHEN EXISTS (SELECT 1 FROM memory_entry WHERE (NEW.memory_id <> -1 AND memory_entry.memory_id = NEW.memory_id))
BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER memory_rejection_no_replace BEFORE INSERT ON memory_rejection
WHEN EXISTS (SELECT 1 FROM memory_rejection WHERE (NEW.rejection_id <> -1 AND memory_rejection.rejection_id = NEW.rejection_id))
BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER memory_tombstone_no_replace BEFORE INSERT ON memory_tombstone
WHEN EXISTS (SELECT 1 FROM memory_tombstone WHERE (NEW.tombstone_id <> -1 AND memory_tombstone.tombstone_id = NEW.tombstone_id) OR (memory_tombstone.memory_id = NEW.memory_id))
BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER observed_agent_run_no_replace BEFORE INSERT ON observed_agent_run
WHEN EXISTS (SELECT 1 FROM observed_agent_run WHERE (observed_agent_run.artifact_id = NEW.artifact_id AND observed_agent_run.trace_id = NEW.trace_id AND observed_agent_run.span_id = NEW.span_id) OR (observed_agent_run.artifact_id = NEW.artifact_id AND observed_agent_run.span_locator = NEW.span_locator) OR (observed_agent_run.observed_run_id = NEW.observed_run_id))
BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER observed_content_no_replace BEFORE INSERT ON observed_content
WHEN EXISTS (SELECT 1 FROM observed_content WHERE (NEW.content_id <> -1 AND observed_content.content_id = NEW.content_id) OR (observed_content.observed_id = NEW.observed_id AND observed_content.attr = NEW.attr))
BEGIN SELECT RAISE(ABORT, 'observed_content rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER observed_model_call_no_replace BEFORE INSERT ON observed_model_call
WHEN EXISTS (SELECT 1 FROM observed_model_call WHERE (observed_model_call.artifact_id = NEW.artifact_id AND observed_model_call.trace_id = NEW.trace_id AND observed_model_call.span_id = NEW.span_id) OR (observed_model_call.artifact_id = NEW.artifact_id AND observed_model_call.span_locator = NEW.span_locator) OR (observed_model_call.observed_call_id = NEW.observed_call_id))
BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER observed_tool_call_no_replace BEFORE INSERT ON observed_tool_call
WHEN EXISTS (SELECT 1 FROM observed_tool_call WHERE (observed_tool_call.artifact_id = NEW.artifact_id AND observed_tool_call.trace_id = NEW.trace_id AND observed_tool_call.span_id = NEW.span_id) OR (observed_tool_call.artifact_id = NEW.artifact_id AND observed_tool_call.span_locator = NEW.span_locator) OR (observed_tool_call.observed_call_id = NEW.observed_call_id))
BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER policy_bundle_no_replace BEFORE INSERT ON policy_bundle
WHEN EXISTS (SELECT 1 FROM policy_bundle WHERE (policy_bundle.policy_id = NEW.policy_id AND policy_bundle.version = NEW.version))
BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER policy_bundle_content_no_replace BEFORE INSERT ON policy_bundle_content
WHEN EXISTS (SELECT 1 FROM policy_bundle_content WHERE (policy_bundle_content.policy_id = NEW.policy_id AND policy_bundle_content.version = NEW.version) OR (policy_bundle_content.bundle_digest = NEW.bundle_digest))
BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER policy_bundle_revocation_no_replace BEFORE INSERT ON policy_bundle_revocation
WHEN EXISTS (SELECT 1 FROM policy_bundle_revocation WHERE (policy_bundle_revocation.policy_id = NEW.policy_id AND policy_bundle_revocation.version = NEW.version))
BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER run_manifest_no_replace BEFORE INSERT ON run_manifest
WHEN EXISTS (SELECT 1 FROM run_manifest WHERE (run_manifest.run_id = NEW.run_id))
BEGIN SELECT RAISE(ABORT, 'run_manifest rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER tool_call_no_replace BEFORE INSERT ON tool_call
WHEN EXISTS (SELECT 1 FROM tool_call WHERE (tool_call.call_id = NEW.call_id))
BEGIN SELECT RAISE(ABORT, 'tool_call rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
