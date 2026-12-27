-- v1.3 Sprint 5d migration 0008 (D-285; forward-only; never edit after release: its sha256 is recorded).
-- Contents (independent review P2/P3/Q-V13-26/Q-V13-30):
--   approval          the operator-CLI approval record. 'origin' can only be 'operator_cli'; the human_approved memory layer
--                     accepts ONLY a source that has an approval row (an 'approval.grant' audit row alone is not enough), so
--                     a caller that merely appends an audit event can no longer mint a human approval.
--   memory_entry      rebuilt (the layer CHECK cannot be altered in place): layer 'verified_outcome' is renamed
--                     'policy_allowed_outcome' (a decision that PASSED THE POLICY, not one confirmed against ground truth).
--                     Rows written under the old name are copied unchanged, stay readable (the read API maps the old name)
--                     and the old name can no longer be written. One source, one entry: a source (decision or approval)
--                     can back at most one entry per layer, tombstoned or not, so an approval is single-use.
--   memory_tombstone / memory_rejection  rebuilt only because they reference memory_entry; rows and ids are copied
--                     unchanged. memory_rejection gains the closed reasons used by the new checks.
-- Every row of the three memory tables is copied with its id; nothing is edited or dropped.

CREATE TABLE approval (
  approval_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_id       INTEGER NOT NULL UNIQUE REFERENCES audit_event (audit_id),
  content_sha256 TEXT NOT NULL CHECK (length(content_sha256) = 64 AND content_sha256 NOT GLOB '*[^0-9a-f]*'),
  origin         TEXT NOT NULL CHECK (origin = 'operator_cli'),
  created_at     TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
CREATE TRIGGER approval_no_update BEFORE UPDATE ON approval BEGIN SELECT RAISE(ABORT, 'approval rows are immutable'); END;
CREATE TRIGGER approval_no_delete BEFORE DELETE ON approval BEGIN SELECT RAISE(ABORT, 'approval rows are append-only'); END;
CREATE TRIGGER approval_no_replace BEFORE INSERT ON approval
WHEN EXISTS (SELECT 1 FROM approval WHERE (NEW.approval_id <> -1 AND approval.approval_id = NEW.approval_id) OR (approval.audit_id = NEW.audit_id))
BEGIN SELECT RAISE(ABORT, 'approval rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER approval_audit_guard BEFORE INSERT ON approval
BEGIN
  SELECT RAISE(ABORT, 'an approval must cite an operator approval.grant audit event with the same digest')
    WHERE NOT EXISTS (SELECT 1 FROM audit_event a
                      WHERE a.audit_id = NEW.audit_id AND a.actor_type = 'operator' AND a.action = 'approval.grant'
                        AND a.object_id = NEW.content_sha256 AND a.after_digest = NEW.content_sha256);
END;

-- ---- memory: rebuild with the renamed layer ------------------------------------------------------------------------
CREATE TABLE memory_entry_v2 (
  memory_id      INTEGER PRIMARY KEY AUTOINCREMENT,
  layer          TEXT NOT NULL CHECK (layer IN ('verified_outcome', 'policy_allowed_outcome', 'human_approved')),
  source_ref     TEXT NOT NULL CHECK (
                   (layer IN ('verified_outcome', 'policy_allowed_outcome') AND source_ref GLOB '[a-z]*-*' AND length(source_ref) <= 128
                      AND instr(source_ref, '-') BETWEEN 2 AND 17 AND instr(source_ref, '-') < length(source_ref)
                      AND substr(source_ref, 1, instr(source_ref, '-') - 1) NOT GLOB '*[^a-z0-9]*'
                      AND source_ref NOT GLOB '*[^A-Za-z0-9._:-]*')
                   OR (layer = 'human_approved' AND source_ref GLOB 'audit-[0-9]*' AND length(source_ref) <= 30
                      AND source_ref NOT GLOB 'audit-*[^0-9]*')),
  content        TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 2000),
  content_sha256 TEXT NOT NULL CHECK (length(content_sha256) = 64 AND content_sha256 NOT GLOB '*[^0-9a-f]*'),
  confidence     REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
  created_at     TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  expires_at     TEXT NOT NULL CHECK (length(expires_at) BETWEEN 20 AND 27 AND expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND expires_at NOT GLOB '*[^0-9TZ:.-]*'
                          AND julianday(expires_at) > julianday(created_at)),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
INSERT INTO memory_entry_v2(memory_id, layer, source_ref, content, content_sha256, confidence, created_at, expires_at, schema_version)
  SELECT memory_id, layer, source_ref, content, content_sha256, confidence, created_at, expires_at, schema_version
  FROM memory_entry ORDER BY memory_id;

CREATE TABLE _bak_tombstone AS SELECT * FROM memory_tombstone;
CREATE TABLE _bak_rejection AS SELECT * FROM memory_rejection;
DROP TABLE memory_tombstone;
DROP TABLE memory_rejection;
DROP TABLE memory_entry;
ALTER TABLE memory_entry_v2 RENAME TO memory_entry;

CREATE TABLE memory_tombstone (
  tombstone_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id      INTEGER NOT NULL UNIQUE REFERENCES memory_entry (memory_id),
  reason         TEXT NOT NULL CHECK (reason IN ('owner_request', 'poisoned', 'superseded', 'policy_change')),
  created_at     TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
INSERT INTO memory_tombstone(tombstone_id, memory_id, reason, created_at, schema_version)
  SELECT tombstone_id, memory_id, reason, created_at, schema_version FROM _bak_tombstone ORDER BY tombstone_id;
DROP TABLE _bak_tombstone;

CREATE TABLE memory_rejection (
  rejection_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  reason          TEXT NOT NULL CHECK (reason IN ('bad_layer', 'bad_origin', 'model_origin', 'not_a_source_ref', 'untrusted_input',
                                                  'source_missing', 'source_not_verified', 'content_mismatch', 'bad_content',
                                                  'missing_ttl', 'ttl_out_of_range', 'confidence_out_of_range', 'db_guard',
                                                  'hash_mismatch',
                                                  'bad_now', 'source_reused', 'policy_binding_missing', 'not_operator_cli',
                                                  'operator_only')),
  origin          TEXT NOT NULL CHECK (origin IN ('harness', 'model_output', 'log_text', 'event_text', 'unknown')),
  proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64 AND proposal_digest NOT GLOB '*[^0-9a-f]*'),
  memory_id       INTEGER REFERENCES memory_entry (memory_id),
  created_at      TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version  INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
INSERT INTO memory_rejection(rejection_id, reason, origin, proposal_digest, memory_id, created_at, schema_version)
  SELECT rejection_id, reason, origin, proposal_digest, memory_id, created_at, schema_version FROM _bak_rejection ORDER BY rejection_id;
DROP TABLE _bak_rejection;

-- ---- triggers (a DROP TABLE removes the table's triggers, so every one is recreated here) ---------------------------
CREATE TRIGGER memory_entry_no_update BEFORE UPDATE ON memory_entry BEGIN SELECT RAISE(ABORT, 'memory_entry rows are immutable'); END;
CREATE TRIGGER memory_entry_no_delete BEFORE DELETE ON memory_entry BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (withdraw with a tombstone)'); END;
CREATE TRIGGER memory_tombstone_no_update BEFORE UPDATE ON memory_tombstone BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are immutable'); END;
CREATE TRIGGER memory_tombstone_no_delete BEFORE DELETE ON memory_tombstone BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only'); END;
CREATE TRIGGER memory_rejection_no_update BEFORE UPDATE ON memory_rejection BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are immutable'); END;
CREATE TRIGGER memory_rejection_no_delete BEFORE DELETE ON memory_rejection BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only'); END;
CREATE TRIGGER memory_entry_no_replace BEFORE INSERT ON memory_entry
WHEN EXISTS (SELECT 1 FROM memory_entry WHERE (NEW.memory_id <> -1 AND memory_entry.memory_id = NEW.memory_id))
BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER memory_tombstone_no_replace BEFORE INSERT ON memory_tombstone
WHEN EXISTS (SELECT 1 FROM memory_tombstone WHERE (NEW.tombstone_id <> -1 AND memory_tombstone.tombstone_id = NEW.tombstone_id) OR (memory_tombstone.memory_id = NEW.memory_id))
BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;
CREATE TRIGGER memory_rejection_no_replace BEFORE INSERT ON memory_rejection
WHEN EXISTS (SELECT 1 FROM memory_rejection WHERE (NEW.rejection_id <> -1 AND memory_rejection.rejection_id = NEW.rejection_id))
BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only (no REPLACE; the UNIQUE key already exists)'); END;

-- One source, one entry: the same (layer, source_ref) can never be written twice, tombstoned or not; the legacy name counts
-- as the new one. Fires before conflict resolution, so INSERT OR REPLACE with another primary key is refused too.
CREATE TRIGGER memory_entry_one_source BEFORE INSERT ON memory_entry
WHEN EXISTS (SELECT 1 FROM memory_entry m WHERE m.source_ref = NEW.source_ref
               AND (m.layer = NEW.layer
                    OR (m.layer IN ('verified_outcome', 'policy_allowed_outcome') AND NEW.layer IN ('verified_outcome', 'policy_allowed_outcome'))))
BEGIN SELECT RAISE(ABORT, 'a memory source backs at most one entry (a tombstoned source is not reusable)'); END;

-- The source must exist and the content must be bound to it (the database enforces this even if the Python API is bypassed).
CREATE TRIGGER memory_entry_source_guard BEFORE INSERT ON memory_entry
BEGIN
  SELECT RAISE(ABORT, 'layer verified_outcome is retired: write policy_allowed_outcome')
    WHERE NEW.layer = 'verified_outcome';
  SELECT RAISE(ABORT, 'policy_allowed_outcome memory must cite a decision that passed policy (with a policy.allow audit row from the policy path), content = its closed-vocabulary rendering')
    WHERE NEW.layer = 'policy_allowed_outcome'
      AND NOT EXISTS (SELECT 1 FROM decision d
                      JOIN audit_event a ON a.object_id = d.decision_id AND a.actor_type = 'policy' AND a.action = 'policy.allow'
                                        AND a.policy_digest = d.policy_digest
                      WHERE d.decision_id = NEW.source_ref AND d.policy_result = 'allow' AND d.approval_status = 'not_required'
                        AND NEW.content = 'task=' || d.task_kind || ' verdict=' || d.verdict
                                          || ' confidence=' || d.confidence_label || ' evidence=' || json_array_length(d.evidence_ids));
  SELECT RAISE(ABORT, 'human_approved memory must cite an approval created by the operator CLI whose digest is the content digest')
    WHERE NEW.layer = 'human_approved'
      AND NOT EXISTS (SELECT 1 FROM approval p JOIN audit_event a ON a.audit_id = p.audit_id
                      WHERE p.audit_id = CAST(substr(NEW.source_ref, 7) AS INTEGER) AND p.origin = 'operator_cli'
                        AND p.content_sha256 = NEW.content_sha256
                        AND a.actor_type = 'operator' AND a.action = 'approval.grant' AND a.after_digest = NEW.content_sha256);
END;
