-- v1.3 Sprint 4c migration 0005 (forward-only; never edit after release: its sha256 is recorded).
-- Contents (D-278):
--   mcp_finding.code accepts two more closed codes, 'wrapper_chain_unresolved' and 'unknown_config_key' (R12, R13,
--   D-277). SQLite cannot alter a CHECK constraint, so the table is rebuilt: create the widened table, copy the rows
--   with their ids, drop the old table, rename, and re-create every trigger the old table carried. Migration 0004 is
--   left byte-identical to its D-276 form, so a ledger created at D-276 upgrades by applying this file.
--   Everything except the code list is copied from 0004 unchanged. The rebuild runs inside the transaction that
--   apply_migrations opens, so any failure (including the foreign-key gate below) rolls the whole file back.

-- ---- 1. the widened table (columns, constraints and the UNIQUE index are those of 0004) ---------------------------
CREATE TABLE mcp_finding_v2 (
  finding_id            INTEGER PRIMARY KEY AUTOINCREMENT,
  inventory_artifact_id TEXT NOT NULL REFERENCES artifact (artifact_id),
  server_token          TEXT NOT NULL CHECK (server_token GLOB '[A-Za-z0-9]*' AND length(server_token) <= 64 AND server_token NOT GLOB '*[^A-Za-z0-9._-]*'),
  code                  TEXT NOT NULL CHECK (code IN ('fs_root_home', 'fs_root_system', 'token_passthrough_suspect',
                                                      'secret_literal_in_config', 'remote_http_plaintext',
                                                      'unpinned_package', 'shell_wrapper', 'dangerous_command_pattern',
                                                      'wrapper_chain_unresolved', 'unknown_config_key')),
  severity              TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  cite_id               TEXT NOT NULL CHECK (cite_id IN ('MCPBP-TOKEN-PASSTHROUGH', 'MCPBP-LOCAL-STARTUP-COMMAND',
                                                         'MCPBP-DANGEROUS-PATTERNS', 'MCPBP-SENSITIVE-LOCATIONS',
                                                         'MCPBP-ENFORCE-HTTPS', 'MCPAZ-TOKEN-THEFT')),
  schema_version        INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  UNIQUE (inventory_artifact_id, server_token, code)
) STRICT;

-- ---- 2. copy (no triggers exist on the new table yet, so the append-only guards do not interfere) ----------------
INSERT INTO mcp_finding_v2(finding_id, inventory_artifact_id, server_token, code, severity, cite_id, schema_version)
  SELECT finding_id, inventory_artifact_id, server_token, code, severity, cite_id, schema_version
  FROM mcp_finding ORDER BY finding_id;
-- keep the AUTOINCREMENT high-water mark of the old table (a row never reuses an id that was ever handed out)
UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'mcp_finding')
  WHERE name = 'mcp_finding_v2' AND EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'mcp_finding');

-- ---- 3. gate: the copy must leave no foreign-key violation ------------------------------------------------------
-- foreign_key_check is read through its table-valued form; a violation makes the CHECK below fail, which aborts the
-- statement and (via apply_migrations) rolls the whole migration back, even on a connection that has
-- foreign_keys=OFF (that pragma cannot be changed inside this transaction).
CREATE TEMP TABLE mcp_finding_0005_gate (ok INTEGER NOT NULL CHECK (ok = 1));
INSERT INTO mcp_finding_0005_gate
  SELECT CASE WHEN (SELECT count(*) FROM pragma_foreign_key_check('mcp_finding_v2')) = 0 THEN 1 ELSE 0 END;
DROP TABLE mcp_finding_0005_gate;

-- ---- 4. swap (DROP TABLE removes the old table's triggers and its UNIQUE index with it) ----------------------------
DROP TABLE mcp_finding;
ALTER TABLE mcp_finding_v2 RENAME TO mcp_finding;

-- ---- 5. every trigger the old table had, verbatim from 0004 ---------------------------------------------------------
CREATE TRIGGER mcp_finding_no_update BEFORE UPDATE ON mcp_finding BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are immutable'); END;
CREATE TRIGGER mcp_finding_no_delete BEFORE DELETE ON mcp_finding BEGIN SELECT RAISE(ABORT, 'mcp_finding rows are append-only'); END;
CREATE TRIGGER mcp_finding_guard BEFORE INSERT ON mcp_finding
BEGIN
  SELECT RAISE(ABORT, 'mcp_finding must cite a stored, non-public mcp-inventory artifact')
    WHERE NOT EXISTS (SELECT 1 FROM artifact a WHERE a.artifact_id = NEW.inventory_artifact_id
                      AND a.content_type = 'application/x-sentinel-mcp-inventory-v1+json'
                      AND a.sensitivity <> 'public');
END;
