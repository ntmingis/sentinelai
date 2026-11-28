"""R3 step 2 (D-101/D-102): chunking, BM25 maths, gold resolution and the pre-registration guard, on a SYNTHETIC
corpus. The real questions are never ranked here (only their gold documents are re-resolved)."""
import hashlib
import json
import math
import os
import re
import tempfile
import unittest

from sentinelai import rag_bm25 as B

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MD_H2 = """---
title: Rule Exceptions
weight: 70
---

Intro text.

## First
alpha beta
### Sub inside
gamma

```
## not a heading (code)
```

## First
duplicate heading
"""
RULES = """- required_engine_version: 0.1.0
- macro: spawned_process
  condition: evt.type in (execve)
- list: shells
  items: [bash, sh]
- rule: Shell in container
  desc: a shell ran
  condition: spawned_process and proc.name in (shells)
  output: "shell %proc.name"
  priority: WARNING
  tags: [T1059]
- rule: Shell in container
  append: true
  condition: and container
"""
STIX = {"objects": [
    {"type": "attack-pattern", "name": "Hijack Execution Flow", "x_mitre_platforms": ["Windows"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1574"}], "description": "parent"},
    {"type": "attack-pattern", "name": "Dynamic Linker Hijacking", "x_mitre_platforms": ["Linux"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1574.006"}],
     "description": "Abuse LD_PRELOAD (Citation: Man ld.so) here."},
    {"type": "attack-pattern", "name": "Old", "x_mitre_platforms": ["Linux"], "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}], "description": "x"},
    {"type": "attack-pattern", "name": "Gone", "x_mitre_platforms": ["Containers"], "x_mitre_deprecated": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9998"}], "description": "x"},
    {"type": "attack-pattern", "name": "Deploy Container", "x_mitre_platforms": ["Containers"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1610"}], "description": "deploy"}]}


class TestChunking(unittest.TestCase):
    def test_markdown_highest_level_fences_front_matter(self):
        c = B.chunk_markdown("doc", MD_H2)
        self.assertEqual([x["id"] for x in c], ["doc::intro", "doc::h:First", "doc::h:First#2"])
        self.assertIn("Rule Exceptions", c[0]["text"])                  # title kept, rest of front matter dropped
        self.assertNotIn("weight", c[0]["text"])
        self.assertIn("### Sub inside", c[1]["text"])                    # ### stays inside its ## chunk
        self.assertIn("## not a heading (code)", c[1]["text"])           # heading inside ``` ignored
        only3 = B.chunk_markdown("f", "### A\nx\n### B\ny\n")
        self.assertEqual([x["id"] for x in only3], ["f::h:A", "f::h:B"])   # D-102: ### when no ##
        self.assertEqual([x["id"] for x in B.chunk_markdown("n", "plain\ntext\n")], ["n::intro"])

    def test_rules_items(self):
        c = B.chunk_rules("r", RULES.encode())
        self.assertEqual([x["id"] for x in c], ["r::macro:spawned_process", "r::list:shells", "r::rule:Shell in container",
                                                "r::rule:Shell in container#2"])
        self.assertIn("a shell ran", c[2]["text"])
        self.assertIn("bash sh", c[1]["text"])

    def test_attack_filter_and_names(self):
        c = B.chunk_attack("attack", json.dumps(STIX).encode())
        self.assertEqual([x["name"] for x in c], ["T1574.006", "T1610"])  # Windows-only / revoked / deprecated dropped
        self.assertIn("Hijack Execution Flow: Dynamic Linker Hijacking", c[0]["text"])
        self.assertNotIn("Citation", c[0]["text"])

    def test_unknown_source_refused(self):
        with self.assertRaises(ValueError):
            B.source_kind("something_else")


class TestBM25(unittest.TestCase):
    def docs(self):
        return [{"id": "d1", "text": "memfd exec memfd"}, {"id": "d2", "text": "shell exec"},
                {"id": "d3", "text": "unrelated words here"}]

    def test_score_matches_hand_computation(self):
        idx = B.BM25(self.docs(), 1.2, 0.75)
        n, avgdl = 3, (3 + 2 + 3) / 3
        idf = lambda d: math.log(1 + (n - d + 0.5) / (d + 0.5))           # noqa: E731
        part = lambda f, dl: f * 2.2 / (f + 1.2 * (1 - 0.75 + 0.75 * dl / avgdl))   # noqa: E731
        want_d1 = idf(1) * part(2, 3) + idf(2) * part(1, 3)
        r = dict(idx.rank("memfd exec"))
        self.assertAlmostEqual(r["d1"], want_d1, places=9)
        self.assertAlmostEqual(r["d2"], idf(2) * part(1, 2), places=9)
        self.assertEqual(r["d3"], 0.0)
        self.assertEqual(dict(idx.rank("memfd memfd exec")), r)            # distinct query terms once

    def test_ties_by_id_and_zero_score_never_counts(self):
        idx = B.BM25([{"id": "b", "text": "x"}, {"id": "a", "text": "x"}, {"id": "c", "text": "y"}], 1.2, 0.75)
        self.assertEqual([i for i, _ in idx.rank("x")][:2], ["a", "b"])
        res = B.evaluate([{"qid": "Q", "query": "zzz", "gold": ["a"]}], idx, 3)[0]
        self.assertEqual((res["hit"], res["first_gold_rank"], res["rr"]), (False, None, 0.0))
        res = B.evaluate([{"qid": "Q", "query": "y", "gold": ["c"]}], idx, 3)[0]
        self.assertEqual((res["hit"], res["first_gold_rank"], res["rr"]), (True, 1, 1.0))


class TestGoldAndGuard(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = t.name
        raw = os.path.join(self.root, "rag", "raw")
        os.makedirs(raw)
        files = {"falcodoc_x": MD_H2.encode(), "rules_y": RULES.encode(), "attack_enterprise": json.dumps(STIX).encode()}
        lines = ["id\turl\tcommit\tbytes\tsha256\tfetched_at\tlicense"]
        for k, v in files.items():
            open(os.path.join(raw, k), "wb").write(v)
            lines.append(f"{k}\tu\tc\t{len(v)}\t{hashlib.sha256(v).hexdigest()}\tt\tl")
        self.sources = os.path.join(self.root, "rag", "sources_ledger.tsv")
        open(self.sources, "w").write("\n".join(lines) + "\n")
        self.raw = raw
        self.q = [{"qid": "Q1", "query": "shell container", "gold": [["rules_y", "item:Shell in container"]]},
                  {"qid": "Q2", "query": "LD_PRELOAD linker", "gold": [["attack_enterprise", "technique:T1574.006"]]}]

    def write(self, ledger_rows=None, cfg=None):
        rag = os.path.join(self.root, "rag")
        json.dump(self.q, open(os.path.join(rag, "questions.json"), "w"))
        json.dump(B.CONFIG if cfg is None else cfg, open(os.path.join(rag, "bm25_config.json"), "w"))
        rows = ledger_rows or B.build_ledger(self.q, B.corpus(self.raw, self.sources))
        open(os.path.join(rag, "questions_ledger.tsv"), "w").write(B.ledger_text(rows))

    def test_resolve_kinds_and_missing(self):
        ch = B.corpus(self.raw, self.sources)
        self.assertEqual(B.resolve(["rules_y", "item:Shell in container"], ch),
                         ["rules_y::rule:Shell in container", "rules_y::rule:Shell in container#2"])
        self.assertEqual(B.resolve(["falcodoc_x", "heading:First"], ch), ["falcodoc_x::h:First", "falcodoc_x::h:First#2"])
        self.assertEqual(B.resolve(["falcodoc_x", "contains:### Sub inside"], ch), ["falcodoc_x::h:First"])
        self.assertEqual(B.resolve(["attack_enterprise", "technique:T1610"], ch), ["attack_enterprise::tech:T1610"])
        for sel in (["rules_y", "item:Nope"], ["falcodoc_x", "heading:Nope"], ["rules_y", "bogus:x"]):
            with self.assertRaises(ValueError):
                B.resolve(sel, ch)

    def test_full_run_on_synthetic_corpus(self):
        self.write()
        res = B.run(self.raw, self.sources, root=self.root, require_committed=False)
        self.assertEqual((res["n"], res["hits"]), (2, 2))
        self.assertEqual(res["verdict"], "FAIL")                           # threshold is for 13 questions
        self.assertIn("R3 — BM25", B.render(res))

    def test_guards(self):
        self.write()
        with self.assertRaises(RuntimeError):                              # not a git repo -> not committed
            B.run(self.raw, self.sources, root=self.root, require_committed=True)
        self.write(cfg=dict(B.CONFIG, k1=2.0))
        with self.assertRaisesRegex(RuntimeError, "differs"):
            B.run(self.raw, self.sources, root=self.root, require_committed=False)
        self.write(ledger_rows=[{"qid": "Q1", "query": "shell container", "gold": ["rules_y::macro:spawned_process"]},
                                {"qid": "Q2", "query": "LD_PRELOAD linker", "gold": ["attack_enterprise::tech:T1574.006"]}])
        with self.assertRaisesRegex(RuntimeError, "re-resolve"):
            B.run(self.raw, self.sources, root=self.root, require_committed=False)
        open(os.path.join(self.raw, "rules_y"), "a").write("# tampered\n")
        with self.assertRaisesRegex(RuntimeError, "corpus"):
            B.run(self.raw, self.sources, root=self.root, require_committed=False)


class TestRepoFiles(unittest.TestCase):
    def test_questions_match_the_approved_table_and_config_matches_code(self):
        rows = {}
        for ln in open(os.path.join(ROOT, "rag", "QUESTIONS_DRAFT.md"), encoding="utf-8"):
            m = re.match(r"^\| (Q\d+) \| (.+?) \| ", ln)
            if m:
                rows[m.group(1)] = m.group(2).strip()
        qs = json.load(open(os.path.join(ROOT, "rag", "questions.json"), encoding="utf-8"))
        self.assertEqual({q["qid"]: q["query"] for q in qs}, rows)
        self.assertEqual(len(qs), B.CONFIG["threshold"]["of"])
        self.assertEqual(json.load(open(os.path.join(ROOT, "rag", "bm25_config.json"), encoding="utf-8")), B.CONFIG)

    def test_ledger_re_resolves_on_the_pinned_corpus(self):
        raw = os.path.join(ROOT, "rag", "raw")
        if not os.path.isdir(raw):
            self.skipTest("pinned corpus not fetched (rag_fetch)")
        qs = json.load(open(os.path.join(ROOT, "rag", "questions.json"), encoding="utf-8"))
        rows = B.build_ledger(qs, B.corpus(raw, os.path.join(ROOT, "rag", "sources_ledger.tsv")))   # gold only, no ranking
        self.assertEqual(open(os.path.join(ROOT, "rag", "questions_ledger.tsv"), encoding="utf-8").read(), B.ledger_text(rows))


if __name__ == "__main__":
    unittest.main()
