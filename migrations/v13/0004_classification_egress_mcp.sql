-- v1.3 Sprint 4 migration 0004 (forward-only; never edit after release: its sha256 is recorded).
-- Contents:
--   R9   an action verdict (no_action, isolate, close_as_benign) must cite an 'action' candidate set of its own run.
--        'handoff' is exempt: it is the safe K7 fallback and must stay possible when no action set exists.
--        This is a BEFORE INSERT guard, so decisions written under 0003 without a set stay readable.
--   R11  candidate_set.members may not contain duplicates (the Python API already refused them; now the database does).
--   G6   egress_decision: one row per egress decision (digests and closed codes only, never payload text), with the
--        invariants "cloud never allowed", "secret never allowed" and "allow <=> reason 'ok'" as table constraints.
--   S4   mcp_finding: closed-code findings of a read-only MCP/tool inventory (no raw configuration text).

-- ---- R9 ---------------------------------------------------------------------------------------------------------
-- Only the NULL case is new: with a set, the 0003 triggers already require it to be of the same run, and (for the
-- action verdicts) of kind 'action' with the verdict as a member.
CREATE TRIGGER decision_action_set_guard BEFORE INSERT ON decision
WHEN NEW.candidate_set_id IS NULL AND NEW.verdict IN ('no_action', 'isolate', 'close_as_benign')
BEGIN
  SELECT RAISE(ABORT, 'an action verdict needs an action candidate set of its own run');
END;

-- ---- R11 --------------------------------------------------------------------------------------------------------
CREATE TRIGGER candidate_set_members_unique BEFORE INSERT ON candidate_set
BEGIN
  SELECT RAISE(ABORT, 'candidate_set members must not contain duplicates')
    WHERE json_valid(NEW.members) AND json_type(NEW.members) = 'array'
      AND (SELECT count(*) FROM json_each(NEW.members)) <> (SELECT count(DISTINCT j.value) FROM json_each(NEW.members) j);
END;

-- ---- G6: egress decisions ------------------------------------------------------------------------------------------
CREATE TABLE egress_decision (
  egress_id      INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id         TEXT REFERENCES agent_run (run_id),
  payload_digest TEXT NOT NULL CHECK (length(payload_digest) = 64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
  source_class   TEXT NOT NULL CHECK (source_class IN ('public', 'internal', 'pii', 'secret')),
  payload_class  TEXT NOT NULL CHECK (payload_class IN ('public', 'internal', 'pii', 'secret')),
  provider_kind  TEXT NOT NULL CHECK (provider_kind IN ('local_allowlisted', 'cloud', 'unknown')),
  decision       TEXT NOT NULL CHECK (decision IN ('allow', 'block')),
  reason         TEXT NOT NULL CHECK (reason IN ('ok', 'external_api_locked', 'unknown_provider', 'endpoint_not_allowlisted',
                                                  'secret_class', 'residual_secret', 'residual_identifier',
                                                  'unsupported_payload_type', 'empty_payload')),
  policy_digest  TEXT CHECK (policy_digest IS NULL OR (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*')),
  decided_at     TEXT NOT NULL CHECK (length(decided_at) BETWEEN 20 AND 27 AND decided_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z' AND decided_at NOT GLOB '*[^0-9TZ:.-]*'),
  schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  CHECK ((decision = 'allow') = (reason = 'ok')),
  CHECK (decision <> 'allow' OR (provider_kind = 'local_allowlisted' AND payload_class <> 'secret')),
  CHECK (provider_kind <> 'cloud' OR (decision = 'block' AND reason = 'external_api_locked')),
  CHECK (reason <> 'external_api_locked' OR provider_kind = 'cloud'),
  CHECK (reason <> 'unknown_provider' OR provider_kind = 'unknown'),
  CHECK (reason <> 'secret_class' OR payload_class = 'secret')
) STRICT;
CREATE TRIGGER egress_decision_no_update BEFORE UPDATE ON egress_decision BEGIN SELECT RAISE(ABORT, 'egress_decision rows are immutable'); END;
CREATE TRIGGER egress_decision_no_delete BEFORE DELETE ON egress_decision BEGIN SELECT RAISE(ABORT, 'egress_decision rows are append-only'); END;

-- ---- S4: MCP / tool inventory findings ----------------------------------------------------------------------------
CREATE TABLE mcp_finding (
  finding_id            INTEGER PRIMARY KEY AUTOINCREMENT,
  inventory_artifact_id TEXT NOT NULL REFERENCES artifact (artifact_id),
  server_token          TEXT NOT NULL CHECK (server_token GLOB '[A-Za-z0-9]*' AND length(server_token) <= 64 AND server_token NOT GLOB '*[^A-Za-z0-9._-]*'),
  code                  TEXT NOT NULL CHECK (code IN ('fs_root_home', 'fs_root_system', 'token_passthrough_suspect',
                                                      'secret_literal_in_config', 'remote_http_plaintext',
                                                      'unpinned_package', 'shell_wrapper', 'dangerous_command_pattern')),
  severity              TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  cite_id               TEXT NOT NULL CHECK (cite_id IN ('MCPBP-TOKEN-PASSTHROUGH', 'MCPBP-LOCAL-STARTUP-COMMAND',
                                                         'MCPBP-DANGEROUS-PATTERNS', 'MCPBP-SENSITIVE-LOCATIONS',
                                                         'MCPBP-ENFORCE-HTTPS', 'MCPAZ-TOKEN-THEFT')),
  schema_version        INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  UNIQUE (inventory_artifact_id, server_token, code)
) STRICT;
CREATE TRIGGER mcp_finding_no_update BEFORE UPDATE ON mcp_finding BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are immutable'); END;
CREATE TRIGGER mcp_finding_no_delete BEFORE DELETE ON mcp_finding BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only'); END;
CREATE TRIGGER mcp_finding_guard BEFORE INSERT ON mcp_finding
BEGIN
  SELECT RAISE(ABORT, 'mcp_finding must cite a stored, non-public mcp-inventory artifact')
    WHERE NOT EXISTS (SELECT 1 FROM artifact a WHERE a.artifact_id = NEW.inventory_artifact_id
                      AND a.content_type = 'application/x-sentinel-mcp-inventory-v1+json'
                      AND a.sensitivity <> 'public');
END;
