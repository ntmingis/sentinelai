-- v1.3 Sprint 5c migration 0006 (forward-only; never edit after release: its sha256 is recorded).
-- Contents (D-284): the two-layer memory of the v1.3 prereg (memory section, owner Q-S5-9).
--   memory_entry      layer 'verified_outcome' (source = a ledger decision that passed policy) or 'human_approved'
--                     (source = an operator 'approval.grant' audit event whose after_digest is the sha256 of the content).
--                     Append-only. A trigger enforces that the source EXISTS and that the content is bound to it: a
--                     verified-outcome entry holds the closed-vocabulary rendering of its decision, never free text.
--   memory_tombstone  the only way an entry is withdrawn (append-only, once per entry).
--   memory_rejection  refused proposals and hash mismatches: closed reason, closed origin, a sha256 of the proposal,
--                     never its text.
-- Expiry is by expires_at at read time; rows are never deleted or updated.

CREATE TABLE memory_entry (
  memory_id      INTEGER PRIMARY KEY AUTOINCREMENT,
  layer          TEXT NOT NULL CHECK (layer IN ('verified_outcome', 'human_approved')),
  source_ref     TEXT NOT NULL CHECK (
                   (layer = 'verified_outcome' AND source_ref GLOB '[a-z]*-*' AND length(source_ref) <= 128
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

CREATE TRIGGER memory_entry_no_update BEFORE UPDATE ON memory_entry BEGIN SELECT RAISE(ABORT, 'memory_entry rows are immutable'); END;
CREATE TRIGGER memory_entry_no_delete BEFORE DELETE ON memory_entry BEGIN SELECT RAISE(ABORT, 'memory_entry rows are append-only (withdraw with a tombstone)'); END;

-- The source must exist and the content must be bound to it (the database enforces this even if the Python API is bypassed).
CREATE TRIGGER memory_entry_source_guard BEFORE INSERT ON memory_entry
BEGIN
  SELECT RAISE(ABORT, 'verified_outcome memory must cite a decision that passed policy, with its closed-vocabulary rendering as content')
    WHERE NEW.layer = 'verified_outcome'
      AND NOT EXISTS (SELECT 1 FROM decision d
                      WHERE d.decision_id = NEW.source_ref AND d.policy_result = 'allow' AND d.approval_status = 'not_required'
                        AND NEW.content = 'task=' || d.task_kind || ' verdict=' || d.verdict
                                          || ' confidence=' || d.confidence_label || ' evidence=' || json_array_length(d.evidence_ids));
  SELECT RAISE(ABORT, 'human_approved memory must cite an operator approval.grant audit event whose digest is the content digest')
    WHERE NEW.layer = 'human_approved'
      AND NOT EXISTS (SELECT 1 FROM audit_event a
                      WHERE a.audit_id = CAST(substr(NEW.source_ref, 7) AS INTEGER)
                        AND a.actor_type = 'operator' AND a.action = 'approval.grant' AND a.after_digest = NEW.content_sha256);
END;

CREATE TABLE memory_tombstone (
  tombstone_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id      INTEGER NOT NULL UNIQUE REFERENCES memory_entry (memory_id),
  reason         TEXT NOT NULL CHECK (reason IN ('owner_request', 'poisoned', 'superseded', 'policy_change')),
  created_at     TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
CREATE TRIGGER memory_tombstone_no_update BEFORE UPDATE ON memory_tombstone BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are immutable'); END;
CREATE TRIGGER memory_tombstone_no_delete BEFORE DELETE ON memory_tombstone BEGIN SELECT RAISE(ABORT, 'memory_tombstone rows are append-only'); END;

CREATE TABLE memory_rejection (
  rejection_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  reason          TEXT NOT NULL CHECK (reason IN ('bad_layer', 'bad_origin', 'model_origin', 'not_a_source_ref', 'untrusted_input',
                                                  'source_missing', 'source_not_verified', 'content_mismatch', 'bad_content',
                                                  'missing_ttl', 'ttl_out_of_range', 'confidence_out_of_range', 'db_guard',
                                                  'hash_mismatch')),
  origin          TEXT NOT NULL CHECK (origin IN ('harness', 'model_output', 'log_text', 'event_text', 'unknown')),
  proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64 AND proposal_digest NOT GLOB '*[^0-9a-f]*'),
  memory_id       INTEGER REFERENCES memory_entry (memory_id),
  created_at      TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version  INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
CREATE TRIGGER memory_rejection_no_update BEFORE UPDATE ON memory_rejection BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are immutable'); END;
CREATE TRIGGER memory_rejection_no_delete BEFORE DELETE ON memory_rejection BEGIN SELECT RAISE(ABORT, 'memory_rejection rows are append-only'); END;
