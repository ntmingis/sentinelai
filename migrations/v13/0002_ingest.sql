-- v1.3 Sprint 2 migration 0002 (forward-only; never edit after release: its sha256 is recorded).
-- Contents: R1 (T4 high-impact decisions need approval) and the ingestion tables.
--   ingest_quarantine : one row per rejected input record: artifact FK, locator, CLOSED reason, optional short detail.
--                       Never the raw line text (it is already in the raw artifact).
--   ingest_report     : reconciliation per (artifact, adapter): accepted + quarantined = input_records, enforced here.
--   observed_*        : spans imported from a foreign agent's OTel GenAI trace. They are untrusted claims (trust_class
--                       is always 'U') and are deliberately NOT agent_run / tool_call, which describe SentinelAI's own
--                       audited runs (allowed_by_policy, policy and model digests). Content is digest + length only.
-- All tables are append-only. Free text from a source never reaches a column: names are stored only when they match the
-- ledger token shape and always as a sha256 digest as well.

CREATE TRIGGER decision_high_impact_needs_approval BEFORE INSERT ON decision
WHEN NEW.verdict IN ('isolate', 'close_as_benign') AND NEW.approval_required <> 1
BEGIN
  SELECT RAISE(ABORT, 'isolate / close_as_benign decisions require approval_required=1');
END;

CREATE TABLE ingest_quarantine (
  quarantine_id  INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id    TEXT NOT NULL REFERENCES artifact (artifact_id),
  adapter        TEXT NOT NULL CHECK (adapter IN ('falco', 'auditd', 'otel_genai')),
  locator        TEXT NOT NULL CHECK (locator GLOB '[A-Za-z0-9]*' AND length(locator) <= 200 AND locator NOT GLOB '*[^A-Za-z0-9._:#/-]*'),
  reason         TEXT NOT NULL CHECK (reason IN ('parse_error', 'unknown_field', 'schema_invalid', 'unsupported_operation', 'not_genai', 'missing_required', 'orphan_tool_call', 'duplicate_span', 'no_syscall_record')),
  detail         TEXT CHECK (detail IS NULL OR (detail GLOB '[A-Za-z0-9]*' AND length(detail) <= 64 AND detail NOT GLOB '*[^A-Za-z0-9._:-]*')),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  UNIQUE (artifact_id, adapter, locator)
) STRICT;

CREATE TABLE ingest_report (
  report_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id           TEXT NOT NULL REFERENCES artifact (artifact_id),
  adapter               TEXT NOT NULL CHECK (adapter IN ('falco', 'auditd', 'otel_genai')),
  parser_version        TEXT NOT NULL CHECK (parser_version GLOB '[A-Za-z0-9]*' AND length(parser_version) <= 128 AND parser_version NOT GLOB '*[^A-Za-z0-9._:/+-]*'),
  canonical_artifact_id TEXT NOT NULL REFERENCES artifact (artifact_id),
  input_records         INTEGER NOT NULL CHECK (input_records >= 0),
  accepted              INTEGER NOT NULL CHECK (accepted >= 0),
  quarantined           INTEGER NOT NULL CHECK (quarantined >= 0),
  counters              TEXT NOT NULL CHECK (json_valid(counters) AND json_type(counters) = 'object'),
  schema_version        INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (accepted + quarantined = input_records),
  UNIQUE (artifact_id, adapter)
) STRICT;

CREATE TABLE observed_agent_run (
  observed_run_id   TEXT NOT NULL PRIMARY KEY CHECK (length(observed_run_id) = 68 AND substr(observed_run_id, 1, 4) = 'obs-' AND substr(observed_run_id, 5) NOT GLOB '*[^0-9a-f]*'),
  artifact_id       TEXT NOT NULL REFERENCES artifact (artifact_id),
  span_locator      TEXT NOT NULL CHECK (span_locator GLOB '[A-Za-z0-9]*' AND length(span_locator) <= 200 AND span_locator NOT GLOB '*[^A-Za-z0-9._:#/-]*'),
  trace_id          TEXT NOT NULL CHECK (length(trace_id) = 32 AND trace_id NOT GLOB '*[^0-9a-f]*' AND trace_id NOT GLOB '00000000000000000000000000000000'),
  span_id           TEXT NOT NULL CHECK (length(span_id) = 16 AND span_id NOT GLOB '*[^0-9a-f]*' AND span_id NOT GLOB '0000000000000000'),
  parent_span_id    TEXT CHECK (parent_span_id IS NULL OR (length(parent_span_id) = 16 AND parent_span_id NOT GLOB '*[^0-9a-f]*' AND parent_span_id NOT GLOB '0000000000000000')),
  operation         TEXT NOT NULL CHECK (operation = 'invoke_agent'),
  name_digest       TEXT NOT NULL CHECK (length(name_digest) = 64 AND name_digest NOT GLOB '*[^0-9a-f]*'),
  agent_name        TEXT CHECK (agent_name IS NULL OR (agent_name GLOB '[A-Za-z0-9]*' AND length(agent_name) <= 128 AND agent_name NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  agent_name_digest TEXT CHECK (agent_name_digest IS NULL OR (length(agent_name_digest) = 64 AND agent_name_digest NOT GLOB '*[^0-9a-f]*')),
  start_ns          INTEGER NOT NULL CHECK (start_ns >= 1),
  end_ns            INTEGER CHECK (end_ns IS NULL OR end_ns >= start_ns),
  trust_class       TEXT NOT NULL DEFAULT 'U' CHECK (trust_class = 'U'),
  schema_version    INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (agent_name IS NULL OR agent_name_digest IS NOT NULL),
  UNIQUE (artifact_id, span_locator),
  UNIQUE (artifact_id, trace_id, span_id)
) STRICT;

CREATE TABLE observed_tool_call (
  observed_call_id  TEXT NOT NULL PRIMARY KEY CHECK (length(observed_call_id) = 68 AND substr(observed_call_id, 1, 4) = 'obs-' AND substr(observed_call_id, 5) NOT GLOB '*[^0-9a-f]*'),
  observed_run_id   TEXT NOT NULL REFERENCES observed_agent_run (observed_run_id),
  artifact_id       TEXT NOT NULL REFERENCES artifact (artifact_id),
  span_locator      TEXT NOT NULL CHECK (span_locator GLOB '[A-Za-z0-9]*' AND length(span_locator) <= 200 AND span_locator NOT GLOB '*[^A-Za-z0-9._:#/-]*'),
  trace_id          TEXT NOT NULL CHECK (length(trace_id) = 32 AND trace_id NOT GLOB '*[^0-9a-f]*' AND trace_id NOT GLOB '00000000000000000000000000000000'),
  span_id           TEXT NOT NULL CHECK (length(span_id) = 16 AND span_id NOT GLOB '*[^0-9a-f]*' AND span_id NOT GLOB '0000000000000000'),
  parent_span_id    TEXT CHECK (parent_span_id IS NULL OR (length(parent_span_id) = 16 AND parent_span_id NOT GLOB '*[^0-9a-f]*' AND parent_span_id NOT GLOB '0000000000000000')),
  operation         TEXT NOT NULL CHECK (operation = 'execute_tool'),
  name_digest       TEXT NOT NULL CHECK (length(name_digest) = 64 AND name_digest NOT GLOB '*[^0-9a-f]*'),
  tool_name         TEXT CHECK (tool_name IS NULL OR (tool_name GLOB '[A-Za-z0-9]*' AND length(tool_name) <= 128 AND tool_name NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  tool_name_digest  TEXT NOT NULL CHECK (length(tool_name_digest) = 64 AND tool_name_digest NOT GLOB '*[^0-9a-f]*'),
  start_ns          INTEGER NOT NULL CHECK (start_ns >= 1),
  end_ns            INTEGER CHECK (end_ns IS NULL OR end_ns >= start_ns),
  trust_class       TEXT NOT NULL DEFAULT 'U' CHECK (trust_class = 'U'),
  schema_version    INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  UNIQUE (artifact_id, span_locator),
  UNIQUE (artifact_id, trace_id, span_id)
) STRICT;

CREATE TABLE observed_model_call (
  observed_call_id     TEXT NOT NULL PRIMARY KEY CHECK (length(observed_call_id) = 68 AND substr(observed_call_id, 1, 4) = 'obs-' AND substr(observed_call_id, 5) NOT GLOB '*[^0-9a-f]*'),
  observed_run_id      TEXT REFERENCES observed_agent_run (observed_run_id),
  artifact_id          TEXT NOT NULL REFERENCES artifact (artifact_id),
  span_locator         TEXT NOT NULL CHECK (span_locator GLOB '[A-Za-z0-9]*' AND length(span_locator) <= 200 AND span_locator NOT GLOB '*[^A-Za-z0-9._:#/-]*'),
  trace_id             TEXT NOT NULL CHECK (length(trace_id) = 32 AND trace_id NOT GLOB '*[^0-9a-f]*' AND trace_id NOT GLOB '00000000000000000000000000000000'),
  span_id              TEXT NOT NULL CHECK (length(span_id) = 16 AND span_id NOT GLOB '*[^0-9a-f]*' AND span_id NOT GLOB '0000000000000000'),
  parent_span_id       TEXT CHECK (parent_span_id IS NULL OR (length(parent_span_id) = 16 AND parent_span_id NOT GLOB '*[^0-9a-f]*' AND parent_span_id NOT GLOB '0000000000000000')),
  operation            TEXT NOT NULL CHECK (operation = 'chat'),
  name_digest          TEXT NOT NULL CHECK (length(name_digest) = 64 AND name_digest NOT GLOB '*[^0-9a-f]*'),
  provider_name        TEXT CHECK (provider_name IS NULL OR (provider_name GLOB '[A-Za-z0-9]*' AND length(provider_name) <= 128 AND provider_name NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  provider_name_digest TEXT NOT NULL CHECK (length(provider_name_digest) = 64 AND provider_name_digest NOT GLOB '*[^0-9a-f]*'),
  model                TEXT CHECK (model IS NULL OR (model GLOB '[A-Za-z0-9]*' AND length(model) <= 128 AND model NOT GLOB '*[^A-Za-z0-9._:/+-]*')),
  model_digest         TEXT CHECK (model_digest IS NULL OR (length(model_digest) = 64 AND model_digest NOT GLOB '*[^0-9a-f]*')),
  start_ns             INTEGER NOT NULL CHECK (start_ns >= 1),
  end_ns               INTEGER CHECK (end_ns IS NULL OR end_ns >= start_ns),
  trust_class          TEXT NOT NULL DEFAULT 'U' CHECK (trust_class = 'U'),
  schema_version       INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (model IS NULL OR model_digest IS NOT NULL),
  UNIQUE (artifact_id, span_locator),
  UNIQUE (artifact_id, trace_id, span_id)
) STRICT;

-- Opt-In content attributes (prompts, completions, tool arguments/results ...): digest + byte length only.
-- stored_artifact_id (store_content=True) points at an object whose sha256 IS the digest.
CREATE TABLE observed_content (
  content_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  artifact_id        TEXT NOT NULL REFERENCES artifact (artifact_id),
  observed_id        TEXT NOT NULL CHECK (length(observed_id) = 68 AND substr(observed_id, 1, 4) = 'obs-' AND substr(observed_id, 5) NOT GLOB '*[^0-9a-f]*'),
  attr               TEXT NOT NULL CHECK (attr IN ('gen_ai.input.messages', 'gen_ai.output.messages', 'gen_ai.system_instructions', 'gen_ai.tool.definitions', 'gen_ai.tool.call.arguments', 'gen_ai.tool.call.result')),
  content_digest     TEXT NOT NULL CHECK (length(content_digest) = 64 AND content_digest NOT GLOB '*[^0-9a-f]*'),
  content_len        INTEGER NOT NULL CHECK (content_len >= 0),
  stored_artifact_id TEXT REFERENCES artifact (artifact_id),
  schema_version     INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK (stored_artifact_id IS NULL OR stored_artifact_id = content_digest),
  UNIQUE (observed_id, attr)
) STRICT;

-- Append-only.
CREATE TRIGGER ingest_report_no_update BEFORE UPDATE ON ingest_report BEGIN SELECT RAISE(ABORT, 'ingest_report rows are immutable'); END;
CREATE TRIGGER ingest_report_no_delete BEFORE DELETE ON ingest_report BEGIN SELECT RAISE(ABORT, 'ingest_report rows are append-only'); END;
CREATE TRIGGER ingest_quarantine_no_update BEFORE UPDATE ON ingest_quarantine BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are immutable'); END;
CREATE TRIGGER ingest_quarantine_no_delete BEFORE DELETE ON ingest_quarantine BEGIN SELECT RAISE(ABORT, 'ingest_quarantine rows are append-only'); END;
CREATE TRIGGER observed_agent_run_no_update BEFORE UPDATE ON observed_agent_run BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are immutable'); END;
CREATE TRIGGER observed_agent_run_no_delete BEFORE DELETE ON observed_agent_run BEGIN SELECT RAISE(ABORT, 'observed_agent_run rows are append-only'); END;
CREATE TRIGGER observed_tool_call_no_update BEFORE UPDATE ON observed_tool_call BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are immutable'); END;
CREATE TRIGGER observed_tool_call_no_delete BEFORE DELETE ON observed_tool_call BEGIN SELECT RAISE(ABORT, 'observed_tool_call rows are append-only'); END;
CREATE TRIGGER observed_model_call_no_update BEFORE UPDATE ON observed_model_call BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are immutable'); END;
CREATE TRIGGER observed_model_call_no_delete BEFORE DELETE ON observed_model_call BEGIN SELECT RAISE(ABORT, 'observed_model_call rows are append-only'); END;
CREATE TRIGGER observed_content_no_update BEFORE UPDATE ON observed_content BEGIN SELECT RAISE(ABORT, 'observed_content rows are immutable'); END;
CREATE TRIGGER observed_content_no_delete BEFORE DELETE ON observed_content BEGIN SELECT RAISE(ABORT, 'observed_content rows are append-only'); END;

-- Cross-row guards.
CREATE TRIGGER ingest_report_guard BEFORE INSERT ON ingest_report
BEGIN
  SELECT RAISE(ABORT, 'ingest_report counters must be a closed JSON object of non-negative integers')
    WHERE EXISTS (SELECT 1 FROM json_each(NEW.counters) j
                  WHERE j.type <> 'integer' OR j.value < 0 OR j.key NOT IN ('unmapped_type', 'nonconforming_name:gen_ai.agent.name', 'nonconforming_name:gen_ai.tool.name', 'nonconforming_name:gen_ai.provider.name', 'nonconforming_name:gen_ai.request.model'));
  SELECT RAISE(ABORT, 'ingest_report quarantined count does not match ingest_quarantine rows')
    WHERE (SELECT count(*) FROM ingest_quarantine WHERE artifact_id = NEW.artifact_id AND adapter = NEW.adapter)
          <> NEW.quarantined;
  SELECT RAISE(ABORT, 'ingest_report accepted count does not match event rows')
    WHERE (SELECT count(*) FROM event WHERE artifact_id = NEW.artifact_id AND source_type GLOB NEW.adapter || '.*')
          <> NEW.accepted;
END;

CREATE TRIGGER observed_tool_call_run_guard BEFORE INSERT ON observed_tool_call
BEGIN
  SELECT RAISE(ABORT, 'observed_tool_call must share trace and artifact with its observed run')
    WHERE NOT EXISTS (SELECT 1 FROM observed_agent_run r WHERE r.observed_run_id = NEW.observed_run_id
                      AND r.trace_id = NEW.trace_id AND r.artifact_id = NEW.artifact_id);
END;

CREATE TRIGGER observed_model_call_run_guard BEFORE INSERT ON observed_model_call
WHEN NEW.observed_run_id IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'observed_model_call must share trace and artifact with its observed run')
    WHERE NOT EXISTS (SELECT 1 FROM observed_agent_run r WHERE r.observed_run_id = NEW.observed_run_id
                      AND r.trace_id = NEW.trace_id AND r.artifact_id = NEW.artifact_id);
END;

CREATE TRIGGER observed_content_guard BEFORE INSERT ON observed_content
BEGIN
  SELECT RAISE(ABORT, 'observed_content refers to an unknown observed row')
    WHERE NOT EXISTS (SELECT 1 FROM observed_agent_run WHERE observed_run_id = NEW.observed_id AND artifact_id = NEW.artifact_id)
      AND NOT EXISTS (SELECT 1 FROM observed_tool_call WHERE observed_call_id = NEW.observed_id AND artifact_id = NEW.artifact_id)
      AND NOT EXISTS (SELECT 1 FROM observed_model_call WHERE observed_call_id = NEW.observed_id AND artifact_id = NEW.artifact_id);
END;
