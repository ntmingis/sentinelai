-- v1.3 Sprint 3 migration 0003 (forward-only; never edit after release: its sha256 is recorded).
-- Contents:
--   R7  the ingest_report counter whitelist gains 'unknown_wrapper_field'.
--   G4  policy bundles: a digest map (policy_bundle_content), append-only revocation (policy_bundle_revocation),
--       a run_manifest table, runs may only cite a registered, non-revoked bundle, every NEW decision carries exactly
--       one policy_digest equal to its run's bundle digest.
--   R2  a decision may only cite a candidate set of its own run; action verdicts must be members of an action set.
-- The pre-existing policy_bundle.revoked_at column stays (SQLite cannot drop it without a rebuild) but is no longer
-- writable: revocation is an INSERT into policy_bundle_revocation.

-- ---- R7 ---------------------------------------------------------------------------------------------------------
DROP TRIGGER ingest_report_guard;
CREATE TRIGGER ingest_report_guard BEFORE INSERT ON ingest_report
BEGIN
  SELECT RAISE(ABORT, 'ingest_report counters must be a closed JSON object of non-negative integers')
    WHERE EXISTS (SELECT 1 FROM json_each(NEW.counters) j
                  WHERE j.type <> 'integer' OR j.value < 0 OR j.key NOT IN ('unmapped_type', 'unknown_wrapper_field', 'nonconforming_name:gen_ai.agent.name', 'nonconforming_name:gen_ai.tool.name', 'nonconforming_name:gen_ai.provider.name', 'nonconforming_name:gen_ai.request.model'));
  SELECT RAISE(ABORT, 'ingest_report quarantined count does not match ingest_quarantine rows')
    WHERE (SELECT count(*) FROM ingest_quarantine WHERE artifact_id = NEW.artifact_id AND adapter = NEW.adapter)
          <> NEW.quarantined;
  SELECT RAISE(ABORT, 'ingest_report accepted count does not match event rows')
    WHERE (SELECT count(*) FROM event WHERE artifact_id = NEW.artifact_id AND source_type GLOB NEW.adapter || '.*')
          <> NEW.accepted;
END;

-- ---- G4: bundle digest map + append-only revocation ---------------------------------------------------------------
-- The bundle digest (sha256 of the canonical bundle bytes) is the artifact id of the stored bundle. One digest maps to
-- exactly one (policy_id, version): registering the same bytes twice under another name is refused.
CREATE TABLE policy_bundle_content (
  policy_id      TEXT NOT NULL,
  version        TEXT NOT NULL,
  bundle_digest  TEXT NOT NULL UNIQUE REFERENCES artifact (artifact_id) CHECK (length(bundle_digest) = 64 AND bundle_digest NOT GLOB '*[^0-9a-f]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  PRIMARY KEY (policy_id, version),
  FOREIGN KEY (policy_id, version) REFERENCES policy_bundle (policy_id, version)
) STRICT;

CREATE TABLE policy_bundle_revocation (
  policy_id      TEXT NOT NULL,
  version        TEXT NOT NULL,
  revoked_at     TEXT NOT NULL CHECK (length(revoked_at) BETWEEN 20 AND 27 AND revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND revoked_at NOT GLOB '*[^0-9TZ:.-]*'),
  reason         TEXT CHECK (reason IS NULL OR (reason GLOB '[A-Za-z0-9]*' AND length(reason) <= 128 AND reason NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  PRIMARY KEY (policy_id, version),
  FOREIGN KEY (policy_id, version) REFERENCES policy_bundle (policy_id, version)
) STRICT;

-- Carry a legacy 0001-style revocation (policy_bundle.revoked_at set by UPDATE) into the append-only table.
INSERT INTO policy_bundle_revocation(policy_id, version, revoked_at, reason, schema_version)
  SELECT policy_id, version, revoked_at, NULL, 1 FROM policy_bundle WHERE revoked_at IS NOT NULL;

-- policy_bundle is now fully immutable: revocation is an INSERT above, never an UPDATE (the old once-only UPDATE
-- trigger from 0001 is replaced; the revoked_at column stays only because SQLite cannot drop it without a rebuild).
DROP TRIGGER policy_bundle_revoke_once;
CREATE TRIGGER policy_bundle_no_update BEFORE UPDATE ON policy_bundle BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are immutable; revoke by inserting into policy_bundle_revocation'); END;

CREATE TRIGGER policy_bundle_content_no_update BEFORE UPDATE ON policy_bundle_content BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are immutable'); END;
CREATE TRIGGER policy_bundle_content_no_delete BEFORE DELETE ON policy_bundle_content BEGIN SELECT RAISE(ABORT, 'policy_bundle_content rows are append-only'); END;
CREATE TRIGGER policy_bundle_revocation_no_update BEFORE UPDATE ON policy_bundle_revocation BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are immutable'); END;
CREATE TRIGGER policy_bundle_revocation_no_delete BEFORE DELETE ON policy_bundle_revocation BEGIN SELECT RAISE(ABORT, 'policy_bundle_revocation rows are append-only'); END;

CREATE TRIGGER policy_bundle_content_guard BEFORE INSERT ON policy_bundle_content
BEGIN
  SELECT RAISE(ABORT, 'policy bundle content must be a stored policy-bundle artifact')
    WHERE NOT EXISTS (SELECT 1 FROM artifact a WHERE a.artifact_id = NEW.bundle_digest
                      AND a.content_type = 'application/x-sentinel-policy-bundle-v1+json');
END;

-- ---- G4: runs may only cite a registered, non-revoked bundle (NULL stays allowed: a run without a bundle) --------
CREATE TRIGGER agent_run_policy_guard BEFORE INSERT ON agent_run
WHEN NEW.policy_bundle_digest IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'agent_run cites an unregistered policy bundle')
    WHERE NOT EXISTS (SELECT 1 FROM policy_bundle_content c WHERE c.bundle_digest = NEW.policy_bundle_digest);
  SELECT RAISE(ABORT, 'agent_run cites a revoked policy bundle')
    WHERE EXISTS (SELECT 1 FROM policy_bundle_content c JOIN policy_bundle_revocation r
                    ON r.policy_id = c.policy_id AND r.version = c.version
                  WHERE c.bundle_digest = NEW.policy_bundle_digest);
END;

-- ---- G4: run manifest ----------------------------------------------------------------------------------------------
CREATE TABLE run_manifest (
  run_id               TEXT NOT NULL PRIMARY KEY REFERENCES agent_run (run_id),
  manifest_digest      TEXT NOT NULL REFERENCES artifact (artifact_id) CHECK (length(manifest_digest) = 64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
  policy_bundle_digest TEXT NOT NULL REFERENCES policy_bundle_content (bundle_digest) CHECK (length(policy_bundle_digest) = 64 AND policy_bundle_digest NOT GLOB '*[^0-9a-f]*'),
  schema_version       INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;
CREATE TRIGGER run_manifest_no_update BEFORE UPDATE ON run_manifest BEGIN SELECT RAISE(ABORT, 'run_manifest rows are immutable'); END;
CREATE TRIGGER run_manifest_no_delete BEFORE DELETE ON run_manifest BEGIN SELECT RAISE(ABORT, 'run_manifest rows are append-only'); END;
CREATE TRIGGER run_manifest_guard BEFORE INSERT ON run_manifest
BEGIN
  SELECT RAISE(ABORT, 'run_manifest must be a stored run-manifest artifact')
    WHERE NOT EXISTS (SELECT 1 FROM artifact a WHERE a.artifact_id = NEW.manifest_digest
                      AND a.content_type = 'application/x-sentinel-run-manifest-v1+json');
  SELECT RAISE(ABORT, 'run_manifest policy_bundle_digest must equal the run''s policy_bundle_digest')
    WHERE NOT EXISTS (SELECT 1 FROM agent_run r WHERE r.run_id = NEW.run_id
                      AND r.policy_bundle_digest = NEW.policy_bundle_digest);
END;

-- ---- G4: every NEW decision is tied to exactly one policy digest = its run's bundle digest -------------------------
-- Design choice (D-275): a column, not a link table. A link table row is a second INSERT, so a decision could exist
-- with no link (or two). One nullable-for-history column + a BEFORE INSERT trigger that refuses NULL makes "exactly one"
-- structural and atomic. Decisions written before 0003 keep NULL (they predate the contract); decision rows stay immutable.
ALTER TABLE decision ADD COLUMN policy_digest TEXT CHECK (policy_digest IS NULL OR (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'));

CREATE TRIGGER decision_policy_guard BEFORE INSERT ON decision
BEGIN
  SELECT RAISE(ABORT, 'decision requires a policy_digest')
    WHERE NEW.policy_digest IS NULL;
  SELECT RAISE(ABORT, 'decision policy_digest must equal its run''s policy_bundle_digest')
    WHERE NOT EXISTS (SELECT 1 FROM agent_run r WHERE r.run_id = NEW.run_id
                      AND r.policy_bundle_digest = NEW.policy_digest);
  SELECT RAISE(ABORT, 'decision cites an unregistered policy bundle')
    WHERE NOT EXISTS (SELECT 1 FROM policy_bundle_content c WHERE c.bundle_digest = NEW.policy_digest);
  SELECT RAISE(ABORT, 'decision cites a revoked policy bundle')
    WHERE EXISTS (SELECT 1 FROM policy_bundle_content c JOIN policy_bundle_revocation r
                    ON r.policy_id = c.policy_id AND r.version = c.version
                  WHERE c.bundle_digest = NEW.policy_digest);
END;

-- ---- R2: candidate-set integrity ----------------------------------------------------------------------------------
-- Rules (D-275):
--   1. a decision may only cite a candidate set of its OWN run (an unknown set is refused too);
--   2. kind 'action': the verdict must be one of the set's members (G8: out-of-registry candidate = 0);
--   3. kinds 'event' / 'technique' / 'none': members are ids (or nothing), not verdicts, so there is no membership test,
--      but an action verdict (no_action, handoff, isolate, close_as_benign) can only be justified by an 'action' set.
--   A decision with NO candidate set is not covered by these rules (open question Q-V13-8).
CREATE TRIGGER decision_candidate_guard BEFORE INSERT ON decision
WHEN NEW.candidate_set_id IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'decision cites an unknown candidate set or one of another run')
    WHERE NOT EXISTS (SELECT 1 FROM candidate_set c WHERE c.candidate_set_id = NEW.candidate_set_id AND c.run_id = NEW.run_id);
  SELECT RAISE(ABORT, 'decision verdict is not a member of its action candidate set')
    WHERE EXISTS (SELECT 1 FROM candidate_set c WHERE c.candidate_set_id = NEW.candidate_set_id AND c.kind = 'action')
      AND NOT EXISTS (SELECT 1 FROM candidate_set c, json_each(c.members) j
                      WHERE c.candidate_set_id = NEW.candidate_set_id AND c.kind = 'action' AND j.value = NEW.verdict);
  SELECT RAISE(ABORT, 'an action verdict needs an action candidate set')
    WHERE NEW.verdict IN ('no_action', 'handoff', 'isolate', 'close_as_benign')
      AND EXISTS (SELECT 1 FROM candidate_set c WHERE c.candidate_set_id = NEW.candidate_set_id AND c.kind <> 'action');
END;
