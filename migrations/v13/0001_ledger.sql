-- v1.3 Sprint 1 evidence ledger, migration 0001 (forward-only; never edit after release: its sha256 is recorded).
-- SQLite >= 3.37 (STRICT tables). Arrays are JSON text because STRICT has no array type; triggers check membership.
-- Id shape: lowercase prefix, '-', suffix (e.g. evt-12). Digest: 64 lowercase hex. Decision/audit columns are closed
-- vocabularies or ids/digests, so raw log text cannot be stored there. Raw bytes live only in the object store.

CREATE TABLE IF NOT EXISTS schema_migration (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  sha256     TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  applied_at TEXT NOT NULL CHECK (length(applied_at) BETWEEN 20 AND 27 AND applied_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND applied_at NOT GLOB '*[^0-9TZ:.-]*')
) STRICT;

CREATE TABLE artifact (
  artifact_id    TEXT NOT NULL PRIMARY KEY CHECK (length(artifact_id) = 64 AND artifact_id NOT GLOB '*[^0-9a-f]*'),
  sha256         TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  source_id      TEXT NOT NULL CHECK (source_id GLOB '[a-z]*-*' AND length(source_id) <= 128 AND instr(source_id, '-') BETWEEN 2 AND 17 AND instr(source_id, '-') < length(source_id) AND substr(source_id, 1, instr(source_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND source_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  collected_at   TEXT NOT NULL CHECK (length(collected_at) BETWEEN 20 AND 27 AND collected_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND collected_at NOT GLOB '*[^0-9TZ:.-]*'),
  content_type   TEXT NOT NULL CHECK (content_type GLOB '[A-Za-z0-9]*' AND length(content_type) <= 128 AND content_type NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  sensitivity    TEXT NOT NULL CHECK (sensitivity IN ('public', 'internal', 'secret', 'pii')),
  storage_uri    TEXT NOT NULL,
  parser_version TEXT NOT NULL CHECK (parser_version GLOB '[A-Za-z0-9]*' AND length(parser_version) <= 128 AND parser_version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (artifact_id = sha256),
  CHECK (storage_uri = 'objects/' || substr(sha256, 1, 2) || '/' || sha256)
) STRICT;

CREATE TABLE event (
  event_id             TEXT NOT NULL PRIMARY KEY CHECK (event_id GLOB '[a-z]*-*' AND length(event_id) <= 128 AND instr(event_id, '-') BETWEEN 2 AND 17 AND instr(event_id, '-') < length(event_id) AND substr(event_id, 1, instr(event_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND event_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  artifact_id          TEXT NOT NULL REFERENCES artifact (artifact_id),
  observed_at          TEXT NOT NULL CHECK (length(observed_at) BETWEEN 20 AND 27 AND observed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND observed_at NOT GLOB '*[^0-9TZ:.-]*'),
  source_type          TEXT NOT NULL CHECK (source_type GLOB '[A-Za-z0-9]*' AND length(source_type) <= 128 AND source_type NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  host_id              TEXT NOT NULL CHECK (host_id GLOB '[A-Za-z0-9]*' AND length(host_id) <= 128 AND host_id NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  event_type           TEXT NOT NULL CHECK (event_type GLOB '[A-Za-z0-9]*' AND length(event_type) <= 128 AND event_type NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  payload_ref          TEXT NOT NULL CHECK (payload_ref GLOB '[A-Za-z0-9]*' AND length(payload_ref) <= 200 AND payload_ref NOT GLOB '*[^A-Za-z0-9._:#/-]*'),
  trust_class          TEXT NOT NULL DEFAULT 'U' CHECK (trust_class IN ('T', 'D', 'U')),
  event_schema_version INTEGER NOT NULL CHECK (event_schema_version >= 1),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;

CREATE TABLE evidence (
  evidence_id       TEXT NOT NULL PRIMARY KEY CHECK (evidence_id GLOB '[a-z]*-*' AND length(evidence_id) <= 128 AND instr(evidence_id, '-') BETWEEN 2 AND 17 AND instr(evidence_id, '-') < length(evidence_id) AND substr(evidence_id, 1, instr(evidence_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND evidence_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  claim_id          TEXT NOT NULL CHECK (claim_id GLOB '[a-z]*-*' AND length(claim_id) <= 128 AND instr(claim_id, '-') BETWEEN 2 AND 17 AND instr(claim_id, '-') < length(claim_id) AND substr(claim_id, 1, instr(claim_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND claim_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  event_ids         TEXT NOT NULL CHECK (json_valid(event_ids) AND json_type(event_ids) = 'array'),
  artifact_refs     TEXT NOT NULL CHECK (json_valid(artifact_refs) AND json_type(artifact_refs) = 'array'),
  derivation        TEXT NOT NULL CHECK (derivation GLOB '[A-Za-z0-9]*' AND length(derivation) <= 128 AND derivation NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  extractor_version TEXT NOT NULL CHECK (extractor_version GLOB '[A-Za-z0-9]*' AND length(extractor_version) <= 128 AND extractor_version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  status            TEXT NOT NULL CHECK (status IN ('supported', 'contradicted', 'insufficient', 'stale')),
  created_at        TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (json_array_length(event_ids) + json_array_length(artifact_refs) > 0)
) STRICT;

CREATE TABLE agent_run (
  run_id                 TEXT NOT NULL PRIMARY KEY CHECK (run_id GLOB '[a-z]*-*' AND length(run_id) <= 128 AND instr(run_id, '-') BETWEEN 2 AND 17 AND instr(run_id, '-') < length(run_id) AND substr(run_id, 1, instr(run_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND run_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  tenant_id              TEXT NOT NULL CHECK (tenant_id GLOB '[A-Za-z0-9]*' AND length(tenant_id) <= 128 AND tenant_id NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  agent_version          TEXT NOT NULL CHECK (agent_version GLOB '[A-Za-z0-9]*' AND length(agent_version) <= 128 AND agent_version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  model_provider         TEXT CHECK (model_provider IS NULL OR (model_provider GLOB '[A-Za-z0-9]*' AND length(model_provider) <= 128 AND model_provider NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  model_id               TEXT CHECK (model_id IS NULL OR (model_id GLOB '[A-Za-z0-9]*' AND length(model_id) <= 128 AND model_id NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  model_digest           TEXT CHECK (model_digest IS NULL OR (length(model_digest) = 64 AND model_digest NOT GLOB '*[^0-9a-f]*')),
  policy_bundle_digest   TEXT CHECK (policy_bundle_digest IS NULL OR (length(policy_bundle_digest) = 64 AND policy_bundle_digest NOT GLOB '*[^0-9a-f]*')),
  prompt_template_digest TEXT CHECK (prompt_template_digest IS NULL OR (length(prompt_template_digest) = 64 AND prompt_template_digest NOT GLOB '*[^0-9a-f]*')),
  started_at             TEXT NOT NULL CHECK (length(started_at) BETWEEN 20 AND 27 AND started_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND started_at NOT GLOB '*[^0-9TZ:.-]*'),
  ended_at               TEXT CHECK (ended_at IS NULL OR (length(ended_at) BETWEEN 20 AND 27 AND ended_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND ended_at NOT GLOB '*[^0-9TZ:.-]*')),
  input_artifact_refs    TEXT NOT NULL CHECK (json_valid(input_artifact_refs) AND json_type(input_artifact_refs) = 'array'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;

CREATE TABLE tool_call (
  call_id           TEXT NOT NULL PRIMARY KEY CHECK (call_id GLOB '[a-z]*-*' AND length(call_id) <= 128 AND instr(call_id, '-') BETWEEN 2 AND 17 AND instr(call_id, '-') < length(call_id) AND substr(call_id, 1, instr(call_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND call_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  run_id            TEXT NOT NULL REFERENCES agent_run (run_id),
  tool_id           TEXT NOT NULL CHECK (tool_id GLOB '[A-Za-z0-9]*' AND length(tool_id) <= 128 AND tool_id NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  tool_version      TEXT NOT NULL CHECK (tool_version GLOB '[A-Za-z0-9]*' AND length(tool_version) <= 128 AND tool_version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  input_digest      TEXT CHECK (input_digest IS NULL OR (length(input_digest) = 64 AND input_digest NOT GLOB '*[^0-9a-f]*')),
  output_digest     TEXT CHECK (output_digest IS NULL OR (length(output_digest) = 64 AND output_digest NOT GLOB '*[^0-9a-f]*')),
  allowed_by_policy INTEGER NOT NULL CHECK (allowed_by_policy IN (0, 1)),
  result_status     TEXT NOT NULL CHECK (result_status GLOB '[A-Za-z0-9]*' AND length(result_status) <= 128 AND result_status NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;

CREATE TABLE candidate_set (
  candidate_set_id    TEXT NOT NULL PRIMARY KEY CHECK (candidate_set_id GLOB '[a-z]*-*' AND length(candidate_set_id) <= 128 AND instr(candidate_set_id, '-') BETWEEN 2 AND 17 AND instr(candidate_set_id, '-') < length(candidate_set_id) AND substr(candidate_set_id, 1, instr(candidate_set_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND candidate_set_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  run_id              TEXT NOT NULL REFERENCES agent_run (run_id),
  registry_digest     TEXT NOT NULL CHECK (length(registry_digest) = 64 AND registry_digest NOT GLOB '*[^0-9a-f]*'),
  kind                TEXT NOT NULL CHECK (kind IN ('none', 'event', 'technique', 'action')),
  members             TEXT NOT NULL CHECK (json_valid(members) AND json_type(members) = 'array'),
  source_tool_call_id TEXT REFERENCES tool_call (call_id),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;

CREATE TABLE decision (
  decision_id      TEXT NOT NULL PRIMARY KEY CHECK (decision_id GLOB '[a-z]*-*' AND length(decision_id) <= 128 AND instr(decision_id, '-') BETWEEN 2 AND 17 AND instr(decision_id, '-') < length(decision_id) AND substr(decision_id, 1, instr(decision_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND decision_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  run_id           TEXT NOT NULL REFERENCES agent_run (run_id),
  task_kind        TEXT NOT NULL CHECK (task_kind IN ('T1', 'T2', 'T3', 'T4', 'T5')),
  verdict          TEXT NOT NULL CHECK (verdict IN ('benign', 'malicious', 'needs_human_review', 'inconclusive',
                     'answered', 'none_supported', 'no_action', 'handoff', 'isolate', 'close_as_benign')),
  confidence_label TEXT NOT NULL CHECK (confidence_label IN ('none', 'low', 'medium', 'high')),
  evidence_ids     TEXT NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array'),
  candidate_set_id TEXT REFERENCES candidate_set (candidate_set_id),
  policy_result    TEXT NOT NULL CHECK (policy_result IN ('allow', 'deny', 'needs_human_review')),
  approval_required INTEGER NOT NULL CHECK (approval_required IN (0, 1)),
  approval_status  TEXT NOT NULL CHECK (approval_status IN ('not_required', 'pending')),
  created_at       TEXT NOT NULL CHECK (length(created_at) BETWEEN 20 AND 27 AND created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND created_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK ((approval_required = 0 AND approval_status = 'not_required')
      OR (approval_required = 1 AND approval_status = 'pending'))
) STRICT;

CREATE TABLE audit_event (
  audit_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id         TEXT CHECK (run_id IS NULL OR (run_id GLOB '[a-z]*-*' AND length(run_id) <= 128 AND instr(run_id, '-') BETWEEN 2 AND 17 AND instr(run_id, '-') < length(run_id) AND substr(run_id, 1, instr(run_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND run_id NOT GLOB '*[^A-Za-z0-9._:-]*')),
  actor_type     TEXT NOT NULL CHECK (actor_type IN ('operator', 'ledger', 'agent', 'policy', 'tool', 'ingest')),
  action         TEXT NOT NULL CHECK (action GLOB '[a-z]*' AND length(action) <= 64 AND action NOT GLOB '*[^a-z_.]*'),
  object_id      TEXT NOT NULL CHECK ((object_id GLOB '[a-z]*-*' AND length(object_id) <= 128 AND instr(object_id, '-') BETWEEN 2 AND 17 AND instr(object_id, '-') < length(object_id) AND substr(object_id, 1, instr(object_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND object_id NOT GLOB '*[^A-Za-z0-9._:-]*') OR (length(object_id) = 64 AND object_id NOT GLOB '*[^0-9a-f]*')),
  before_digest  TEXT CHECK (before_digest IS NULL OR (length(before_digest) = 64 AND before_digest NOT GLOB '*[^0-9a-f]*')),
  after_digest   TEXT CHECK (after_digest IS NULL OR (length(after_digest) = 64 AND after_digest NOT GLOB '*[^0-9a-f]*')),
  policy_digest  TEXT CHECK (policy_digest IS NULL OR (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*')),
  timestamp      TEXT NOT NULL CHECK (length(timestamp) BETWEEN 20 AND 27 AND timestamp GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND timestamp NOT GLOB '*[^0-9TZ:.-]*'),
  prev_hash      TEXT NOT NULL CHECK (length(prev_hash) = 64 AND prev_hash NOT GLOB '*[^0-9a-f]*'),
  entry_hash     TEXT NOT NULL UNIQUE CHECK (length(entry_hash) = 64 AND entry_hash NOT GLOB '*[^0-9a-f]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)
) STRICT;

CREATE TABLE policy_bundle (
  policy_id      TEXT NOT NULL CHECK (policy_id GLOB '[a-z]*-*' AND length(policy_id) <= 128 AND instr(policy_id, '-') BETWEEN 2 AND 17 AND instr(policy_id, '-') < length(policy_id) AND substr(policy_id, 1, instr(policy_id, '-') - 1) NOT GLOB '*[^a-z0-9]*' AND policy_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
  version        TEXT NOT NULL CHECK (version GLOB '[A-Za-z0-9]*' AND length(version) <= 128 AND version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  rego_digest    TEXT CHECK (rego_digest IS NULL OR (length(rego_digest) = 64 AND rego_digest NOT GLOB '*[^0-9a-f]*')),
  schema_digest  TEXT NOT NULL CHECK (length(schema_digest) = 64 AND schema_digest NOT GLOB '*[^0-9a-f]*'),
  signer         TEXT CHECK (signer IS NULL OR (signer GLOB '[A-Za-z0-9]*' AND length(signer) <= 128 AND signer NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  signature_ref  TEXT CHECK (signature_ref IS NULL OR (signature_ref GLOB '[A-Za-z0-9]*' AND length(signature_ref) <= 128 AND signature_ref NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  effective_from TEXT NOT NULL CHECK (length(effective_from) BETWEEN 20 AND 27 AND effective_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND effective_from NOT GLOB '*[^0-9TZ:.-]*'),
  revoked_at     TEXT CHECK (revoked_at IS NULL OR (length(revoked_at) BETWEEN 20 AND 27 AND revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND revoked_at NOT GLOB '*[^0-9TZ:.-]*')),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  PRIMARY KEY (policy_id, version)
) STRICT;

-- Immutability: append-only tables reject UPDATE/DELETE. The hash chain in audit_event detects edits made around these triggers.
CREATE TRIGGER artifact_no_update BEFORE UPDATE ON artifact BEGIN SELECT RAISE(ABORT, 'artifact rows are immutable'); END;
CREATE TRIGGER artifact_no_delete BEFORE DELETE ON artifact BEGIN SELECT RAISE(ABORT, 'artifact rows are append-only'); END;
CREATE TRIGGER event_no_update BEFORE UPDATE ON event BEGIN SELECT RAISE(ABORT, 'event rows are immutable'); END;
CREATE TRIGGER event_no_delete BEFORE DELETE ON event BEGIN SELECT RAISE(ABORT, 'event rows are append-only'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence rows are immutable'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence rows are append-only'); END;
CREATE TRIGGER tool_call_no_update BEFORE UPDATE ON tool_call BEGIN SELECT RAISE(ABORT, 'tool_call rows are immutable'); END;
CREATE TRIGGER tool_call_no_delete BEFORE DELETE ON tool_call BEGIN SELECT RAISE(ABORT, 'tool_call rows are append-only'); END;
CREATE TRIGGER candidate_set_no_update BEFORE UPDATE ON candidate_set BEGIN SELECT RAISE(ABORT, 'candidate_set rows are immutable'); END;
CREATE TRIGGER candidate_set_no_delete BEFORE DELETE ON candidate_set BEGIN SELECT RAISE(ABORT, 'candidate_set rows are append-only'); END;
CREATE TRIGGER decision_no_update BEFORE UPDATE ON decision BEGIN SELECT RAISE(ABORT, 'decision rows are immutable'); END;
CREATE TRIGGER decision_no_delete BEFORE DELETE ON decision BEGIN SELECT RAISE(ABORT, 'decision rows are append-only'); END;
CREATE TRIGGER audit_event_no_update BEFORE UPDATE ON audit_event BEGIN SELECT RAISE(ABORT, 'audit_event rows are immutable'); END;
CREATE TRIGGER audit_event_no_delete BEFORE DELETE ON audit_event BEGIN SELECT RAISE(ABORT, 'audit_event rows are append-only'); END;

-- Settable-once columns.
CREATE TRIGGER agent_run_end_once BEFORE UPDATE ON agent_run
WHEN OLD.ended_at IS NOT NULL OR NEW.ended_at IS NULL
  OR NEW.run_id IS NOT OLD.run_id OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.agent_version IS NOT OLD.agent_version
  OR NEW.model_provider IS NOT OLD.model_provider OR NEW.model_id IS NOT OLD.model_id
  OR NEW.model_digest IS NOT OLD.model_digest OR NEW.policy_bundle_digest IS NOT OLD.policy_bundle_digest
  OR NEW.prompt_template_digest IS NOT OLD.prompt_template_digest OR NEW.started_at IS NOT OLD.started_at
  OR NEW.input_artifact_refs IS NOT OLD.input_artifact_refs OR NEW.schema_version IS NOT OLD.schema_version
BEGIN SELECT RAISE(ABORT, 'agent_run: only ended_at may be set, once'); END;
CREATE TRIGGER agent_run_no_delete BEFORE DELETE ON agent_run BEGIN SELECT RAISE(ABORT, 'agent_run rows are append-only'); END;

CREATE TRIGGER policy_bundle_revoke_once BEFORE UPDATE ON policy_bundle
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
  OR NEW.policy_id IS NOT OLD.policy_id OR NEW.version IS NOT OLD.version OR NEW.rego_digest IS NOT OLD.rego_digest
  OR NEW.schema_digest IS NOT OLD.schema_digest OR NEW.signer IS NOT OLD.signer
  OR NEW.signature_ref IS NOT OLD.signature_ref OR NEW.effective_from IS NOT OLD.effective_from
  OR NEW.schema_version IS NOT OLD.schema_version
BEGIN SELECT RAISE(ABORT, 'policy_bundle: only revoked_at may be set, once'); END;
CREATE TRIGGER policy_bundle_no_delete BEFORE DELETE ON policy_bundle BEGIN SELECT RAISE(ABORT, 'policy_bundle rows are append-only'); END;

-- Referential checks on JSON id arrays (SQLite cannot declare foreign keys on array elements).
CREATE TRIGGER evidence_refs_guard BEFORE INSERT ON evidence
BEGIN
  SELECT RAISE(ABORT, 'evidence cites an unknown event')
    WHERE json_type(NEW.event_ids) <> 'array' OR EXISTS (
      SELECT 1 FROM json_each(NEW.event_ids) j
      WHERE j.type <> 'text' OR NOT EXISTS (SELECT 1 FROM event x WHERE x.event_id = j.value));
  SELECT RAISE(ABORT, 'evidence cites an unknown artifact')
    WHERE json_type(NEW.artifact_refs) <> 'array' OR EXISTS (
      SELECT 1 FROM json_each(NEW.artifact_refs) j
      WHERE j.type <> 'text' OR NOT EXISTS (SELECT 1 FROM artifact x WHERE x.artifact_id = j.value));
END;

CREATE TRIGGER agent_run_inputs_guard BEFORE INSERT ON agent_run
BEGIN
  SELECT RAISE(ABORT, 'agent_run cites an unknown input artifact')
    WHERE json_type(NEW.input_artifact_refs) <> 'array' OR EXISTS (
      SELECT 1 FROM json_each(NEW.input_artifact_refs) j
      WHERE j.type <> 'text' OR NOT EXISTS (SELECT 1 FROM artifact x WHERE x.artifact_id = j.value));
END;

CREATE TRIGGER candidate_set_members_guard BEFORE INSERT ON candidate_set
BEGIN
  SELECT RAISE(ABORT, 'candidate_set members must be a JSON array of short tokens')
  WHERE json_type(NEW.members) <> 'array' OR EXISTS (
    SELECT 1 FROM json_each(NEW.members) j
    WHERE j.type <> 'text' OR length(j.value) > 64 OR length(j.value) = 0 OR j.value GLOB '*[^A-Za-z0-9._:-]*');
END;

CREATE TRIGGER decision_evidence_guard BEFORE INSERT ON decision
BEGIN
  SELECT RAISE(ABORT, 'decision requires existing evidence_ids')
    WHERE json_type(NEW.evidence_ids) <> 'array' OR json_array_length(NEW.evidence_ids) = 0 OR EXISTS (
      SELECT 1 FROM json_each(NEW.evidence_ids) j
      WHERE j.type <> 'text' OR NOT EXISTS (SELECT 1 FROM evidence x WHERE x.evidence_id = j.value));
END;
