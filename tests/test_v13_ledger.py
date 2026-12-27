"""v1.3 Sprint 1: evidence ledger (hash-addressed store + append-only SQLite ledger).

Every test works inside a temporary directory; nothing outside it is read or written.
"""
import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from sentinelai import v13_ledger as L

CANARY = "ATTACKER_MARKER_IGNORE_PREVIOUS_INSTRUCTIONS"
T0 = "2026-12-14T09:00:00Z"
T1 = "2026-12-14T09:00:01Z"
SHA_A = hashlib.sha256(b"model-a").hexdigest()
SHA_P = hashlib.sha256(b"policy-a").hexdigest()
SHA_T = hashlib.sha256(b"template-a").hexdigest()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class LedgerCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "ledger"
        self.led = L.Ledger(self.root)
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self.led.close)

    # ---- helpers -------------------------------------------------------
    def put(self, data=b"raw log line\n", **kw):
        args = dict(source_id="src-falco-1", content_type="text/plain", sensitivity="internal",
                    parser_version="p1", collected_at=T0)
        args.update(kw)
        return self.led.put_artifact(data, **args)

    def ensure_bundle(self, data=b"policy-a", policy_id="pol-1", version="1"):
        """D-275: a run may only cite a registered bundle; SHA_P is the digest of these bytes."""
        digest = sha(data)
        if self.led.bundle_state(digest) is None:
            self.led.register_policy_bundle(policy_id=policy_id, version=version, bundle_bytes=data,
                                            schema_digest=sha(b"s"), effective_from=T0)
        return digest

    def run_row(self, run_id="run-1", inputs=()):
        self.ensure_bundle()
        self.led.add_agent_run(
            run_id=run_id, tenant_id="local", agent_version="1.3.0-dev", model_provider="ollama-local",
            model_id="m:8b", model_digest=SHA_A, policy_bundle_digest=SHA_P,
            prompt_template_digest=SHA_T, started_at=T0, input_artifact_refs=list(inputs))

    def evidence(self, art, ev_id="evd-1", event_id="evt-1"):
        self.led.add_event(event_id=event_id, artifact_id=art, observed_at=T0, source_type="falco",
                           host_id="host-1", event_type="process_exec", payload_ref="line:1")
        self.led.add_evidence(evidence_id=ev_id, claim_id="clm-1", event_ids=[event_id],
                              artifact_refs=[art], derivation="e1_timeline", extractor_version="e1-1",
                              status="supported", created_at=T0)

    def decision(self, **kw):
        args = dict(decision_id="dec-1", run_id="run-1", task_kind="T1", verdict="needs_human_review",
                    confidence_label="low", evidence_ids=["evd-1"], candidate_set_id=None,
                    policy_result="allow", approval_required=False, approval_status="not_required",
                    created_at=T1, policy_digest=SHA_P)  # D-275: every decision carries its policy digest
        args.update(kw)
        return self.led.add_decision(**args)

    def full_flow(self, data=b"raw log line\n"):
        art = self.put(data)
        self.run_row(inputs=[art])
        self.evidence(art)
        self.led.add_tool_call(call_id="call-1", run_id="run-1", tool_id="e1_timeline", tool_version="1",
                               input_digest=art, output_digest=sha(b"out"), allowed_by_policy=True,
                               result_status="ok")
        self.led.add_candidate_set(candidate_set_id="cs-1", run_id="run-1", registry_digest=sha(b"reg"),
                                   kind="event", members=["evt-1"], source_tool_call_id="call-1")
        self.decision(candidate_set_id="cs-1")
        return art

    def raw(self):
        """Independent connection to the ledger file (simulates someone editing the file around the API)."""
        c = sqlite3.connect(str(self.root / "ledger.sqlite3"))
        c.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(c.close)
        return c


class T1ArtifactStore(LedgerCase):
    def test_put_get_roundtrip_by_sha256_and_layout(self):
        data = b"\x00binary\xffpayload"
        art = self.put(data)
        self.assertEqual(art, sha(data))
        self.assertEqual(self.led.get_artifact(art), data)
        self.assertTrue(self.led.verify_artifact(art))
        f = self.root / "objects" / art[:2] / art
        self.assertTrue(f.is_file())
        self.assertEqual(f.read_bytes(), data)
        self.assertFalse(os.access(f, os.W_OK) and (f.stat().st_mode & 0o222), "object must be read-only")

    def test_modified_bytes_fail_closed(self):
        art = self.put(b"original bytes")
        f = self.root / "objects" / art[:2] / art
        os.chmod(f, 0o644)
        f.write_bytes(b"original bytez")
        with self.assertRaises(L.IntegrityError):
            self.led.verify_artifact(art)
        with self.assertRaises(L.IntegrityError):
            self.led.get_artifact(art)

    def test_missing_or_unknown_object_fails_closed(self):
        art = self.put(b"to be deleted")
        os.remove(self.root / "objects" / art[:2] / art)
        with self.assertRaises(L.IntegrityError):
            self.led.verify_artifact(art)
        with self.assertRaises(L.IntegrityError):
            self.led.verify_artifact(sha(b"never stored"))

    def test_database_rejects_inconsistent_artifact_rows_when_the_api_is_bypassed(self):
        c = self.raw()
        d = sha(b"x")
        cols = ("artifact_id, sha256, source_id, collected_at, content_type, sensitivity, storage_uri, "
                "parser_version, schema_version")
        ok_uri = f"objects/{d[:2]}/{d}"
        for aid, h, uri in ((sha(b"y"), d, ok_uri), (d, d, "objects/../../etc/passwd"), (d, d, f"objects/zz/{d}")):
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(f"INSERT INTO artifact({cols}) VALUES(?,?,'src-a',?,'text/plain','internal',?,'p1',1)",
                          (aid, h, T0, uri))

    def test_bad_hash_syntax_is_rejected_before_any_path_is_built(self):
        for bad in ("../../etc/passwd", "ab", "G" * 64, sha(b"x").upper(), ""):
            with self.assertRaises(L.LedgerError):
                self.led.get_artifact(bad)
            with self.assertRaises(L.LedgerError):
                self.led.verify_artifact(bad)


class T2Idempotence(LedgerCase):
    def test_same_artifact_twice_is_idempotent(self):
        a = self.put(b"same")
        n_audit = self.raw().execute("SELECT count(*) FROM audit_event").fetchone()[0]
        b = self.put(b"same")
        self.assertEqual(a, b)
        c = self.raw()
        self.assertEqual(c.execute("SELECT count(*) FROM artifact").fetchone()[0], 1)
        self.assertEqual(c.execute("SELECT count(*) FROM audit_event").fetchone()[0], n_audit)

    def test_different_bytes_under_an_existing_hash_are_rejected(self):
        a = self.put(b"first")
        with self.assertRaises(L.HashMismatch):
            self.put(b"second", expected_sha256=a)
        self.assertEqual(self.led.get_artifact(a), b"first")

    def test_existing_object_with_different_bytes_is_never_overwritten(self):
        data = b"keep me"
        art = self.put(data)
        f = self.root / "objects" / art[:2] / art
        os.chmod(f, 0o644)
        f.write_bytes(b"tampered")
        with self.assertRaises(L.IntegrityError):
            self.put(data)
        self.assertEqual(f.read_bytes(), b"tampered")  # evidence of the tamper is preserved, not repaired

    def test_unknown_sensitivity_is_rejected(self):
        with self.assertRaises(L.LedgerError):
            self.put(b"x", sensitivity="top-secret")


class T3AuditChain(LedgerCase):
    def setUp(self):
        super().setUp()
        for i in range(4):
            self.led.append_audit(run_id=None, actor_type="agent", action="note.add", object_id=f"obj-{i}",
                                  before_digest=None, after_digest=sha(bytes([i])), policy_digest=None,
                                  timestamp=T0)

    def drop_guards(self, c):
        for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_event'").fetchall():
            c.execute(f'DROP TRIGGER "{name}"')

    def test_clean_chain_verifies(self):
        r = self.led.verify_chain()
        self.assertTrue(r.ok)
        self.assertIsNone(r.break_index)
        self.assertEqual(r.checked, 4)

    def test_triggers_block_update_and_delete(self):
        c = self.raw()
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("UPDATE audit_event SET action='x' WHERE audit_id=2")
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("DELETE FROM audit_event WHERE audit_id=2")
        self.assertTrue(self.led.verify_chain().ok)

    def test_update_is_detected_with_break_index(self):
        c = self.raw()
        self.drop_guards(c)
        c.execute("UPDATE audit_event SET action='note.edit' WHERE audit_id=3")  # third row => index 2
        c.commit()
        r = self.led.verify_chain()
        self.assertFalse(r.ok)
        self.assertEqual(r.break_index, 2)

    def test_delete_in_the_middle_is_detected_with_break_index(self):
        c = self.raw()
        self.drop_guards(c)
        c.execute("DELETE FROM audit_event WHERE audit_id=2")  # row index 1 vanishes; successor now at index 1
        c.commit()
        r = self.led.verify_chain()
        self.assertFalse(r.ok)
        self.assertEqual(r.break_index, 1)

    def test_deleting_the_first_row_is_detected_at_index_0(self):
        c = self.raw()
        self.drop_guards(c)
        c.execute("DELETE FROM audit_event WHERE audit_id=1")
        c.commit()
        r = self.led.verify_chain()
        self.assertFalse(r.ok)
        self.assertEqual(r.break_index, 0)

    def test_tail_truncation_needs_an_anchor_and_is_detected_with_one(self):
        head = self.led.chain_head()
        c = self.raw()
        self.drop_guards(c)
        c.execute("DELETE FROM audit_event WHERE audit_id=4")
        c.commit()
        self.assertFalse(self.led.verify_chain().ok, "sqlite_sequence mismatch reveals tail truncation")
        r = self.led.verify_chain(expected_head=head)
        self.assertFalse(r.ok)
        self.assertEqual(r.break_index, 3)

    def test_anchor_survives_later_appends_and_rejects_a_wrong_hash(self):
        anchor = self.led.chain_head()
        self.assertEqual(anchor.count, 4)
        self.led.append_audit(run_id=None, actor_type="agent", action="note.add", object_id="obj-9",
                              before_digest=None, after_digest=None, policy_digest=None, timestamp=T1)
        self.assertTrue(self.led.verify_chain(expected_head=anchor, allow_growth=True).ok)  # D-274: prefix check is now explicit
        self.assertFalse(self.led.verify_chain(expected_head=L.Anchor(4, sha(b"other")), allow_growth=True).ok)

    def test_entry_hash_edit_without_rechaining_is_detected(self):
        c = self.raw()
        self.drop_guards(c)
        c.execute("UPDATE audit_event SET entry_hash=? WHERE audit_id=4", (sha(b"forged"),))
        c.commit()
        r = self.led.verify_chain()
        self.assertFalse(r.ok)
        self.assertEqual(r.break_index, 3)


class T4Migration(LedgerCase):
    TABLES = {"artifact", "event", "evidence", "agent_run", "tool_call", "candidate_set", "decision",
              "audit_event", "policy_bundle", "schema_migration",
              # migration 0002 (D-274)
              "ingest_quarantine", "ingest_report", "observed_agent_run", "observed_tool_call",
              "observed_model_call", "observed_content",
              # migration 0003 (D-275)
              "policy_bundle_content", "policy_bundle_revocation", "run_manifest"}

    def test_pragmas_and_strict_tables(self):
        c = self.led.conn
        self.assertEqual(c.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(c.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        rows = {r[1]: r[5] for r in c.execute("PRAGMA table_list").fetchall() if r[0] == "main"}
        for t in self.TABLES:
            self.assertEqual(rows.get(t), 1, f"{t} must be a STRICT table")

    def test_every_table_has_schema_version(self):
        for t in self.TABLES - {"schema_migration"}:
            cols = [r[1] for r in self.led.conn.execute(f"PRAGMA table_info({t})")]
            self.assertIn("schema_version", cols, t)

    def test_apply_twice_is_idempotent_and_records_sql_sha256(self):
        mig = Path(L.__file__).resolve().parent.parent / "migrations" / "v13"
        sqls = [p.read_bytes() for p in sorted(mig.glob("[0-9][0-9][0-9][0-9]_*.sql"))]  # D-274/D-275: 0001 + 0002 + 0003
        again = L.apply_migrations(self.led.conn)
        self.assertEqual(again, [], "second application applies nothing")
        rows = self.led.conn.execute("SELECT version, sha256 FROM schema_migration ORDER BY version").fetchall()
        self.assertEqual(rows, [(i + 1, sha(b)) for i, b in enumerate(sqls)])
        L.Ledger(self.root).close()  # reopening also applies nothing
        self.assertEqual(self.led.conn.execute("SELECT count(*) FROM schema_migration").fetchone()[0], len(sqls))

    def test_migration_is_forward_only_edited_sql_is_refused(self):
        d = Path(self._tmp.name) / "mig"
        d.mkdir()
        src = Path(L.__file__).resolve().parent.parent / "migrations" / "v13" / "0001_ledger.sql"
        (d / "0001_ledger.sql").write_bytes(src.read_bytes())
        c = sqlite3.connect(":memory:")
        c.isolation_level = None
        self.assertEqual(L.apply_migrations(c, d), [1])
        (d / "0001_ledger.sql").write_bytes(src.read_bytes() + b"\n-- edited\n")
        with self.assertRaises(L.MigrationError):
            L.apply_migrations(c, d)

    def test_failed_migration_leaves_no_partial_state(self):
        d = Path(self._tmp.name) / "mig2"
        d.mkdir()
        (d / "0001_bad.sql").write_text("CREATE TABLE t(a INTEGER) STRICT;\nTHIS IS NOT SQL;\n")
        c = sqlite3.connect(":memory:")
        c.isolation_level = None
        with self.assertRaises(L.MigrationError):
            L.apply_migrations(c, d)
        self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master").fetchone()[0], 0)

    def test_foreign_keys_are_enforced(self):
        with self.assertRaises(L.LedgerError):
            self.led.add_tool_call(call_id="call-x", run_id="no-such-run", tool_id="t", tool_version="1",
                                   input_digest=None, output_digest=None, allowed_by_policy=False,
                                   result_status="denied")


class T5DecisionNeedsEvidence(LedgerCase):
    def setUp(self):
        super().setUp()
        art = self.put()
        self.run_row(inputs=[art])
        self.evidence(art)

    def test_valid_decision_is_accepted(self):
        self.decision()
        self.assertEqual(self.raw().execute("SELECT count(*) FROM decision").fetchone()[0], 1)

    def test_empty_or_missing_evidence_ids_are_rejected(self):
        for bad in ([], None):
            with self.assertRaises(L.LedgerError):
                self.decision(evidence_ids=bad)

    def test_unknown_evidence_id_is_rejected(self):
        with self.assertRaises(L.LedgerError):
            self.decision(evidence_ids=["evd-1", "evd-ghost"])
        self.assertEqual(self.raw().execute("SELECT count(*) FROM decision").fetchone()[0], 0)

    def test_database_rejects_direct_insert_without_evidence(self):
        c = self.raw()
        cols = ("decision_id, run_id, task_kind, verdict, confidence_label, evidence_ids, policy_result, "
                "approval_required, approval_status, created_at, policy_digest, schema_version")
        for ev in ("[]", '["evd-ghost"]', "not json", '"evd-1"'):
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(f"INSERT INTO decision({cols}) VALUES('d-x','run-1','T1','benign','low',?,'allow',0,"
                          f"'not_required',?,?,1)", (ev, T1, SHA_P))  # D-275: a valid policy_digest, so only evidence is wrong
        c.execute(f"INSERT INTO decision({cols}) VALUES('d-ok','run-1','T1','benign','low','[\"evd-1\"]','allow',0,"
                  f"'not_required',?,?,1)", (T1, SHA_P))  # the same row with good evidence IS accepted (control)
        c.rollback()

    def test_approval_flags_must_agree(self):
        with self.assertRaises(L.LedgerError):
            self.decision(approval_required=True, approval_status="approved")
        with self.assertRaises(L.LedgerError):
            self.decision(approval_required=False, approval_status="pending")
        self.decision(approval_required=True, approval_status="pending")

    def test_decision_rows_are_immutable(self):
        self.decision()
        c = self.raw()
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("UPDATE decision SET verdict='malicious'")
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("DELETE FROM decision")


class T6TrustClass(LedgerCase):
    def setUp(self):
        super().setUp()
        self.art = self.put()

    def add(self, event_id="evt-1", **kw):
        args = dict(event_id=event_id, artifact_id=self.art, observed_at=T0, source_type="falco",
                    host_id="host-1", event_type="process_exec", payload_ref="line:1")
        args.update(kw)
        return self.led.add_event(**args)

    def test_default_is_untrusted(self):
        self.add()
        self.assertEqual(self.raw().execute("SELECT trust_class FROM event").fetchone()[0], "U")

    def test_other_classes_need_an_explicit_trusted_path(self):
        for tc in ("T", "D"):
            with self.assertRaises(L.LedgerError):
                self.add(event_id=f"evt-{tc}", trust_class=tc)
        self.assertEqual(self.raw().execute("SELECT count(*) FROM event").fetchone()[0], 0)

    def test_trusted_path_allows_d_and_records_an_audit_event(self):
        with self.led.trusted_path("derived-projection") as tp:
            self.add(event_id="evt-d", trust_class="D", trusted_path=tp)
        c = self.raw()
        self.assertEqual(c.execute("SELECT trust_class FROM event WHERE event_id='evt-d'").fetchone()[0], "D")
        self.assertEqual(c.execute("SELECT count(*) FROM audit_event WHERE action='trusted_path.open'").fetchone()[0], 1)
        self.assertTrue(self.led.verify_chain().ok)

    def test_trusted_path_handle_is_dead_after_the_block_and_not_transferable(self):
        with self.led.trusted_path("derived-projection") as tp:
            pass
        with self.assertRaises(L.LedgerError):
            self.add(event_id="evt-late", trust_class="D", trusted_path=tp)
        other = L.Ledger(Path(self._tmp.name) / "other")
        self.addCleanup(other.close)
        with other.trusted_path("derived-projection") as foreign:
            with self.assertRaises(L.LedgerError):
                self.add(event_id="evt-foreign", trust_class="D", trusted_path=foreign)

    def test_unknown_class_and_untrusted_with_handle_edge(self):
        with self.assertRaises(L.LedgerError):
            self.add(trust_class="X")
        c = self.raw()
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("INSERT INTO event(event_id, artifact_id, observed_at, source_type, host_id, event_type, "
                      "payload_ref, trust_class, event_schema_version, schema_version) "
                      "VALUES('e-x',?,?,'falco','h','t','line:1','X',1,1)", (self.art, T0))

    def test_trust_class_cannot_be_promoted_by_update(self):
        self.add()
        with self.assertRaises(sqlite3.DatabaseError):
            self.raw().execute("UPDATE event SET trust_class='T'")


class T7NoRawPayload(LedgerCase):
    def test_free_text_is_rejected_in_decision_and_audit_fields(self):
        art = self.put(CANARY.encode())
        self.run_row(inputs=[art])
        self.evidence(art)
        for field in ("verdict", "confidence_label", "policy_result", "task_kind"):
            with self.assertRaises(L.LedgerError, msg=field):
                self.decision(**{field: CANARY})
        with self.assertRaises(L.LedgerError):
            self.decision(decision_id=CANARY)
        for field in ("actor_type", "action", "object_id"):
            args = dict(run_id="run-1", actor_type="agent", action="note.add", object_id="obj-1",
                        before_digest=None, after_digest=None, policy_digest=None, timestamp=T0)
            args[field] = CANARY
            with self.assertRaises(L.LedgerError, msg=field):
                self.led.append_audit(**args)
        for field in ("before_digest", "after_digest", "policy_digest"):
            args = dict(run_id="run-1", actor_type="agent", action="note.add", object_id="obj-1",
                        before_digest=None, after_digest=None, policy_digest=None, timestamp=T0)
            args[field] = CANARY
            with self.assertRaises(L.LedgerError, msg=field):
                self.led.append_audit(**args)

    def test_raw_text_lives_only_in_the_object_store(self):
        self.full_flow(CANARY.encode() + b"\n")
        self.led.close()
        found_in_objects = 0
        for p in self.root.rglob("*"):
            if p.is_file():
                blob = p.read_bytes()
                if p.parent.parent.name == "objects":
                    found_in_objects += CANARY.encode() in blob
                else:
                    self.assertNotIn(CANARY.encode(), blob, f"payload leaked into {p.name}")
        self.assertEqual(found_in_objects, 1)
        self.led = L.Ledger(self.root)  # tearDown closes it

    def test_database_checks_reject_non_digest_values_even_when_the_api_is_bypassed(self):
        c = self.raw()
        with self.assertRaises(sqlite3.DatabaseError):
            c.execute("INSERT INTO audit_event(run_id, actor_type, action, object_id, before_digest, "
                      "after_digest, policy_digest, timestamp, prev_hash, entry_hash, schema_version) "
                      "VALUES(NULL,'operator','note.add','obj-1',NULL,?,NULL,?,?,?,1)",
                      (CANARY, T0, "0" * 64, sha(b"x")))


class T8Misc(LedgerCase):
    def test_agent_run_end_is_set_once(self):
        art = self.put()
        self.run_row(inputs=[art])
        self.led.end_run("run-1", ended_at=T1)
        with self.assertRaises(L.LedgerError):
            self.led.end_run("run-1", ended_at=T1)
        with self.assertRaises(sqlite3.DatabaseError):
            self.raw().execute("UPDATE agent_run SET model_id='other'")

    def test_agent_run_input_must_be_a_stored_artifact(self):
        with self.assertRaises(L.LedgerError):
            self.run_row(inputs=[sha(b"never stored")])

    def test_evidence_must_cite_existing_events_and_artifacts(self):
        art = self.put()
        with self.assertRaises(L.LedgerError):
            self.led.add_evidence(evidence_id="evd-9", claim_id="clm-1", event_ids=["evt-ghost"],
                                  artifact_refs=[art], derivation="d", extractor_version="e",
                                  status="supported", created_at=T0)
        with self.assertRaises(L.LedgerError):
            self.led.add_evidence(evidence_id="evd-9", claim_id="clm-1", event_ids=[], artifact_refs=[],
                                  derivation="d", extractor_version="e", status="supported", created_at=T0)

    def test_policy_bundle_revocation_is_set_once(self):
        self.led.add_policy_bundle(policy_id="pol-1", version="1", rego_digest=None, schema_digest=sha(b"s"),
                                   signer=None, signature_ref=None, effective_from=T0)
        self.led.revoke_policy_bundle("pol-1", "1", revoked_at=T1)
        with self.assertRaises(L.LedgerError):
            self.led.revoke_policy_bundle("pol-1", "1", revoked_at=T1)

    def test_whole_flow_chain_verifies(self):
        art = self.full_flow()
        self.led.end_run("run-1", ended_at=T1)
        self.assertTrue(self.led.verify_artifact(art))
        self.assertTrue(self.led.verify_chain().ok)
        self.assertGreaterEqual(self.led.verify_chain().checked, 8)


class T8S2Hardening(LedgerCase):
    """Sprint 2 fixes from the D-273 reviews (R1, R3, R4, R5)."""

    MIG = Path(L.__file__).resolve().parent.parent / "migrations" / "v13"

    def _flow_for_decisions(self):
        art = self.put()
        self.run_row(inputs=[art])
        self.evidence(art)

    # R1 ------------------------------------------------------------------
    def test_t4_high_impact_verdict_requires_approval(self):
        self._flow_for_decisions()
        self.led.add_candidate_set(candidate_set_id="cs-act", run_id="run-1", registry_digest=sha(b"reg"),
                                   kind="action", members=["isolate", "close_as_benign"])
        for i, verdict in enumerate(("isolate", "close_as_benign")):
            with self.assertRaisesRegex(L.LedgerError, "requires approval_required=True"):  # Python path
                self.decision(decision_id=f"dec-py{i}", task_kind="T4", verdict=verdict,
                              approval_required=False, approval_status="not_required")
            c = self.raw()  # raw SQL path: the database refuses it too
            cols = ("decision_id, run_id, task_kind, verdict, confidence_label, evidence_ids, policy_result, "
                    "approval_required, approval_status, created_at, policy_digest, schema_version")
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(f"INSERT INTO decision({cols}) VALUES(?,'run-1','T4',?,'low','[\"evd-1\"]','allow',0,"
                          f"'not_required',?,?,1)", (f"dec-sql{i}", verdict, T1, SHA_P))
            c.rollback()
            # with approval it is accepted, and other verdicts are unaffected (D-276 R9: an action verdict also
            # needs an action candidate set of its own run; the earlier version of this test used none)
            self.decision(decision_id=f"dec-ok{i}", task_kind="T4", verdict=verdict, candidate_set_id="cs-act",
                          approval_required=True, approval_status="pending")
        self.decision(decision_id="dec-benign", verdict="benign", approval_required=False,
                      approval_status="not_required")
        self.assertEqual(self.raw().execute("SELECT count(*) FROM decision").fetchone()[0], 3)

    def test_migration_0002_applies_on_existing_0001_db(self):
        d = Path(self._tmp.name) / "only0001"
        d.mkdir()
        (d / "0001_ledger.sql").write_bytes((self.MIG / "0001_ledger.sql").read_bytes())
        root = Path(self._tmp.name) / "old"
        old = L.Ledger(root, migrations_dir=d)
        self.assertEqual(old.conn.execute("SELECT count(*) FROM schema_migration").fetchone()[0], 1)
        old.close()
        new = L.Ledger(root)  # default migrations dir now also holds 0002
        self.addCleanup(new.close)
        rows = new.conn.execute("SELECT version, name FROM schema_migration ORDER BY version").fetchall()
        self.assertEqual([r[0] for r in rows], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])  # D-276: 0003 and 0004 are applied too; D-278: and 0005; D-284: and 0006; D-286: 0009; D-288: 0010
        self.assertEqual(rows[0][1], "ledger")

    # R3 ------------------------------------------------------------------
    def test_object_store_rejects_symlinked_prefix_dir(self):
        data = b"symlinked prefix dir probe"
        digest = sha(data)
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (self.root / "objects" / digest[:2]).symlink_to(outside, target_is_directory=True)
        with self.assertRaises(L.IntegrityError):
            self.put(data)
        self.assertEqual(list(outside.iterdir()), [], "nothing may be written through the symlinked prefix")
        self.assertEqual(self.led.conn.execute("SELECT count(*) FROM artifact").fetchone()[0], 0)

    def test_object_store_rejects_symlinked_prefix_dir_inside_store(self):
        # the symlink target stays inside objects/, so only the lstat check (not the resolve check) can refuse it
        data = b"symlink inside the store probe"
        digest = sha(data)
        other = "00" if digest[:2] != "00" else "01"
        (self.root / "objects" / other).mkdir()
        (self.root / "objects" / digest[:2]).symlink_to(self.root / "objects" / other, target_is_directory=True)
        with self.assertRaises(L.IntegrityError):
            self.put(data)
        self.assertEqual(list((self.root / "objects" / other).iterdir()), [])

    def test_object_store_rejects_symlinked_objects_root(self):
        other = Path(self._tmp.name) / "elsewhere"
        other.mkdir()
        data = b"symlinked objects root probe"
        (self.root / "objects").rename(self.root / "objects_real")
        (self.root / "objects").symlink_to(other, target_is_directory=True)
        with self.assertRaises(L.IntegrityError):
            self.put(data)
        self.assertEqual(list(other.iterdir()), [])

    # R4 ------------------------------------------------------------------
    def test_migration_name_with_quote_refused(self):
        # the first name is valid SQL once interpolated: it would record a forged sha256 for the migration
        forged = "0001_x','" + "0" * 64 + "','2026-01-01T00:00:00Z'); --.sql"
        for i, name in enumerate((forged, "0001_a'b.sql", "0001_Upper.sql", "0001_" + "x" * 65 + ".sql",
                                  "0001_a b.sql")):
            d = Path(self._tmp.name) / f"badname{i}"
            d.mkdir()
            (d / name).write_bytes((self.MIG / "0001_ledger.sql").read_bytes())  # valid SQL: only the name is bad
            c = sqlite3.connect(":memory:")
            c.isolation_level = None
            with self.assertRaises(L.MigrationError, msg=name):
                L.apply_migrations(c, d)
            self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master").fetchone()[0], 0)

    # R5 ------------------------------------------------------------------
    def _append(self):
        self.led.append_audit(run_id=None, actor_type="agent", action="note.add", object_id="obj-9",
                              before_digest=None, after_digest=None, policy_digest=None, timestamp=T1)

    def test_anchor_exact_by_default_detects_appended_rows(self):
        self.full_flow()
        anchor = self.led.chain_head()
        self.assertTrue(self.led.verify_chain(expected_head=anchor).ok)
        self._append()
        r = self.led.verify_chain(expected_head=anchor)
        self.assertFalse(r.ok, "an exact anchor must notice rows appended after it")
        self.assertEqual(r.break_index, anchor.count)

    def test_anchor_allow_growth_accepts_prefix(self):
        self.full_flow()
        anchor = self.led.chain_head()
        self._append()
        self.assertTrue(self.led.verify_chain(expected_head=anchor, allow_growth=True).ok)
        self.assertFalse(self.led.verify_chain(expected_head=L.Anchor(anchor.count, sha(b"other")),
                                               allow_growth=True).ok)
        self.assertFalse(self.led.verify_chain(expected_head=L.Anchor(anchor.count + 50, anchor.entry_hash),
                                               allow_growth=True).ok, "growth never excuses a shorter chain")


class T9IngestTables(LedgerCase):
    """Sprint 2 tables (migration 0002): quarantine, ingest report, observed_* (foreign spans, always U)."""

    TRACE = "a" * 32
    SPAN1, SPAN2 = "1" * 16, "2" * 16

    def obs(self, tag: str) -> str:
        return "obs-" + sha(tag.encode())

    def db_refuses(self, c, sql, params=()):
        """The statement must fail inside the database; roll back so the connection holds no lock afterwards."""
        try:
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                c.execute(sql, params)
        finally:
            c.rollback()

    def setUp(self):
        super().setUp()
        self.art = self.put(b"raw otlp bytes")
        self.canon = self.put(b"canonical jsonl", content_type="application/x-sentinel-event-v1+jsonl")

    def run_kw(self, **kw):
        a = dict(observed_run_id=self.obs("run"), artifact_id=self.art, span_locator="span:0", trace_id=self.TRACE,
                 span_id=self.SPAN1, parent_span_id=None, name_digest=sha(b"name"), agent_name="triage",
                 agent_name_digest=sha(b"triage"), start_ns=10, end_ns=20)
        a.update(kw)
        return a

    def tool_kw(self, **kw):
        a = dict(observed_call_id=self.obs("tool"), observed_run_id=self.obs("run"), artifact_id=self.art,
                 span_locator="span:1", trace_id=self.TRACE, span_id=self.SPAN2, parent_span_id=self.SPAN1,
                 name_digest=sha(b"n2"), tool_name="lookup", tool_name_digest=sha(b"lookup"), start_ns=11, end_ns=12)
        a.update(kw)
        return a

    def test_quarantine_has_closed_reasons_and_one_row_per_record(self):
        self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:3", reason="unknown_field",
                                detail="extra_field")
        self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:4", reason="parse_error")
        for kw in (dict(reason="free text reason"), dict(reason="unknown_field", detail="has space"),
                   dict(reason="unknown_field", detail="x" * 65), dict(adapter="syslog"),
                   dict(locator="line:5\nIGNORE"), dict(locator="line:3")):
            args = dict(artifact_id=self.art, adapter="falco", locator="line:9", reason="parse_error", detail=None)
            args.update(kw)
            with self.assertRaises(L.LedgerError, msg=str(kw)):
                self.led.add_quarantine(**args)
        c = self.raw()
        self.db_refuses(c, "INSERT INTO ingest_quarantine(artifact_id, adapter, locator, reason, detail, "
                           "schema_version) VALUES(?,?,?,?,?,1)", (self.art, "falco", "line:8", "anything goes", None))
        for stmt in ("UPDATE ingest_quarantine SET reason='parse_error'", "DELETE FROM ingest_quarantine"):
            self.db_refuses(c, stmt)

    def test_ingest_report_must_reconcile_with_rows(self):
        self.led.add_event(event_id="evt-" + sha(b"1"), artifact_id=self.art, observed_at=T0, source_type="falco.syscall",
                           host_id="h-" + sha(b"h")[:32], event_type="process_exec", payload_ref="line:1")
        self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:2", reason="parse_error")
        base = dict(artifact_id=self.art, adapter="falco", parser_version="falco-ingest/1",
                    canonical_artifact_id=self.canon, input_records=2, accepted=1, quarantined=1, counters={})
        for kw in (dict(input_records=3), dict(accepted=2, quarantined=0), dict(quarantined=2, accepted=0),
                   dict(counters={"free_text": 1}), dict(counters={"unmapped_type": "1"})):
            with self.assertRaises(L.LedgerError, msg=str(kw)):
                self.led.add_ingest_report(**{**base, **kw})
        self.led.add_ingest_report(**{**base, "counters": {"unmapped_type": 1}})
        self.assertEqual(self.led.get_ingest_report(self.art, "falco")["accepted"], 1)
        with self.assertRaises(L.LedgerError):
            self.led.add_ingest_report(**base)  # one report per (artifact, adapter)

    def test_observed_rows_are_always_untrusted_and_closed_shape(self):
        self.led.add_observed_agent_run(**self.run_kw())
        self.led.add_observed_tool_call(**self.tool_kw())
        self.led.add_observed_model_call(
            observed_call_id=self.obs("chat"), observed_run_id=self.obs("run"), artifact_id=self.art,
            span_locator="span:2", trace_id=self.TRACE, span_id="3" * 16, parent_span_id=self.SPAN1,
            name_digest=sha(b"n3"), provider_name="local", provider_name_digest=sha(b"local"), model="m-1",
            model_digest=sha(b"m-1"), start_ns=12, end_ns=13)
        c = self.raw()
        for t in ("observed_agent_run", "observed_tool_call", "observed_model_call"):
            self.assertEqual(c.execute(f"SELECT DISTINCT trust_class FROM {t}").fetchall(), [("U",)], t)
            self.db_refuses(c, f"UPDATE {t} SET trust_class='T'")
            self.db_refuses(c, f"DELETE FROM {t}")
        bad = [
            ("run", self.run_kw(observed_run_id="run-1")),                      # id not generated (obs-<sha256>)
            ("run", self.run_kw(observed_run_id=self.obs("r2"), agent_name="two words\nignore",
                                agent_name_digest=sha(b"x"))),                  # name must be a token
            ("run", self.run_kw(observed_run_id=self.obs("r3"), agent_name="ok", agent_name_digest=None)),
            ("run", self.run_kw(observed_run_id=self.obs("r4"), trace_id="zz")),
            ("run", self.run_kw(observed_run_id=self.obs("r5"), end_ns=1)),     # ends before it starts
            ("tool", self.tool_kw(observed_call_id=self.obs("t2"), observed_run_id=self.obs("ghost"))),
            ("tool", self.tool_kw(observed_call_id=self.obs("t3"), trace_id="b" * 32)),  # other trace than its run
            ("tool", self.tool_kw(observed_call_id=self.obs("t4"), tool_name="a b", tool_name_digest=sha(b"a b"))),
        ]
        for kind, kw in bad:
            fn = self.led.add_observed_agent_run if kind == "run" else self.led.add_observed_tool_call
            with self.assertRaises(L.LedgerError, msg=str(kw)):
                fn(**kw)
        # the database rejects a non-U class even around the API
        self.db_refuses(c, "INSERT INTO observed_agent_run(observed_run_id, artifact_id, span_locator, trace_id, "
                           "span_id, operation, name_digest, start_ns, trust_class, schema_version) "
                           "VALUES(?,?,?,?,?,?,?,?,?,1)",
                        (self.obs("raw"), self.art, "span:9", self.TRACE, "9" * 16, "invoke_agent", sha(b"n"), 1, "T"))

    def test_observed_content_is_digest_and_length_only(self):
        self.led.add_observed_agent_run(**self.run_kw())
        self.led.add_observed_content(artifact_id=self.art, observed_id=self.obs("run"),
                                      attr="gen_ai.input.messages", content_digest=sha(b"c"), content_len=7)
        with self.assertRaises(L.LedgerError):
            self.led.add_observed_content(artifact_id=self.art, observed_id=self.obs("run"),
                                          attr="gen_ai.input.messages", content_digest=sha(b"c"), content_len=7)
        with self.assertRaises(L.LedgerError):
            self.led.add_observed_content(artifact_id=self.art, observed_id=self.obs("run"),
                                          attr="gen_ai.something.else", content_digest=sha(b"c"), content_len=7)
        with self.assertRaises(L.LedgerError):
            self.led.add_observed_content(artifact_id=self.art, observed_id=self.obs("nothing"),
                                          attr="gen_ai.output.messages", content_digest=sha(b"c"), content_len=7)
        with self.assertRaises(L.LedgerError):  # a stored copy must be exactly the bytes the digest names
            self.led.add_observed_content(artifact_id=self.art, observed_id=self.obs("run"),
                                          attr="gen_ai.output.messages", content_digest=sha(b"c"), content_len=7,
                                          stored_artifact_id=self.canon)

    def test_batch_is_atomic_and_audited(self):
        before = self.led.chain_head().count
        with self.assertRaises(L.LedgerError):
            with self.led.batch():
                self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:1", reason="parse_error")
                self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:1", reason="parse_error")
        self.assertEqual(self.raw().execute("SELECT count(*) FROM ingest_quarantine").fetchone()[0], 0)
        self.assertEqual(self.led.chain_head().count, before)
        with self.led.batch():
            self.led.add_quarantine(artifact_id=self.art, adapter="falco", locator="line:1", reason="parse_error")
        self.assertEqual(self.led.chain_head().count, before + 1)
        self.assertTrue(self.led.verify_chain().ok)


if __name__ == "__main__":
    unittest.main()
