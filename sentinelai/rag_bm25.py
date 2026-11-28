"""R3 step 2 (D-042, D-043, D-101, D-102): BM25 retrieval baseline over the pinned public corpus, PRE-REGISTERED.

Order (D-042): chunk + resolve the gold documents (no ranking is computed) -> commit `rag/questions.json`,
`rag/bm25_config.json`, `rag/questions_ledger.tsv` -> ONE run. Changing a question, a gold document or a parameter
after the run needs a new DECISIONS entry that says it was done after seeing the results.

    python -m sentinelai.rag_bm25 chunks               # chunk counts per source (no retrieval)
    python -m sentinelai.rag_bm25 config               # write rag/bm25_config.json from CONFIG
    python -m sentinelai.rag_bm25 ledger               # resolve gold selectors -> rag/questions_ledger.tsv
    python -m sentinelai.rag_bm25 run [--publish]      # refuses unless the three files are committed + unchanged,
                                                       # the corpus matches rag/sources_ledger.tsv and the ledger re-resolves
Chunking (owner D-101/D-102): Falco docs by the HIGHEST heading level present in the page (## if any, else ###, else
the whole page), YAML front matter dropped except its title, headings inside ``` fences ignored; rule files one
document per rule / macro / list item; ATT&CK one document per technique (platform Containers OR Linux, not revoked,
not deprecated, "(Citation: …)" markers removed). Scoring: a hit = >= 1 gold chunk in the top 3; MRR reported, not
judged. Deterministic: ties broken by chunk id.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import os
import re
import subprocess
import sys

from sentinelai import rule_input as RI

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAG = os.path.join(HERE, "rag")
QUESTIONS = os.path.join(RAG, "questions.json")
CONFIG_PATH = os.path.join(RAG, "bm25_config.json")
LEDGER = os.path.join(RAG, "questions_ledger.tsv")
CONFIG = {
    "decisions": "D-042 (BM25 baseline; embedding ablation only if below threshold), D-043 (ATT&CK Containers+Linux, "
                 "top-3 hit, MRR), D-101 (questions, structural chunks, two-gold = any), D-102 (highest heading level)",
    "k1": 1.2, "b": 0.75,
    "idf": "ln(1 + (N - n + 0.5) / (n + 0.5))",
    "tokenizer": "lower-case, tokens = regex [a-z0-9]+ (no stemming, no stop words)",
    "query_terms": "each distinct query token once",
    "ties": "score descending, then chunk id ascending",
    "top_k": 3,
    "hit": "at least one gold chunk ranked <= top_k",
    "mrr": "mean over questions of 1 / rank of the first gold chunk in the full ranking (0 if no gold chunk at all)",
    "threshold": {"hits_at_least": 11, "of": 13},
    "chunking": {"falco_docs": "highest heading level present (## else ### else whole page); front matter dropped "
                               "except title; headings inside ``` fences ignored",
                 "rule_files": "one chunk per rule / macro / list item: name, desc, condition, output, items, tags",
                 "attack": "one chunk per technique: id, name ('Parent: Sub'), description without (Citation: ...); "
                           "platforms Containers OR Linux; not revoked / deprecated"},
}
TOKEN = re.compile(r"[a-z0-9]+")
CITATION = re.compile(r"\(Citation:[^)]*\)")
ATTACK_PLATFORMS = {"Containers", "Linux"}


def tokens(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


# ---------------------------------------------------------------- chunking (no ranking)
def _uniq(cid: str, seen: collections.Counter) -> str:
    seen[cid] += 1
    return cid if seen[cid] == 1 else f"{cid}#{seen[cid]}"


def chunk_markdown(source: str, text: str) -> list[dict]:
    lines = text.splitlines()
    title = ""
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is not None:
            title = next((ln.split(":", 1)[1].strip() for ln in lines[1:end] if ln.startswith("title:")), "")
            lines = lines[end + 1:]
    fence, levels = False, set()
    marks = []                                        # (line index, level, heading) outside code fences
    for i, ln in enumerate(lines):
        if ln.lstrip().startswith("```"):
            fence = not fence
            continue
        m = re.match(r"^(#{2,3}) (.+?)\s*$", ln)
        if m and not fence:
            marks.append((i, len(m.group(1)), m.group(2)))
            levels.add(len(m.group(1)))
    level = min(levels) if levels else None
    cuts = [(i, h) for i, lv, h in marks if lv == level]
    out, seen = [], collections.Counter()
    first = cuts[0][0] if cuts else len(lines)
    intro = "\n".join(([title] if title else []) + lines[:first]).strip()
    if intro:
        out.append({"id": _uniq(f"{source}::intro", seen), "source": source, "kind": "section", "name": title or "(intro)",
                    "text": intro})
    for n, (i, h) in enumerate(cuts):
        j = cuts[n + 1][0] if n + 1 < len(cuts) else len(lines)
        out.append({"id": _uniq(f"{source}::h:{h}", seen), "source": source, "kind": "section", "name": h,
                    "text": "\n".join(lines[i:j]).strip()})
    return out


def chunk_rules(source: str, data: bytes) -> list[dict]:
    docs = RI.load_yaml(data) or []
    out, seen = [], collections.Counter()
    for it in docs if isinstance(docs, list) else []:
        if not isinstance(it, dict):
            continue
        kind = next((k for k in ("rule", "macro", "list") if k in it), None)
        if kind is None:
            continue
        name = str(it[kind])
        parts = [name] + [str(it[k]) for k in ("desc", "condition", "output") if it.get(k) is not None]
        if isinstance(it.get("items"), list):
            parts.append(" ".join(str(x) for x in it["items"]))
        if isinstance(it.get("tags"), list):
            parts.append(" ".join(str(x) for x in it["tags"]))
        out.append({"id": _uniq(f"{source}::{kind}:{name}", seen), "source": source, "kind": kind, "name": name,
                    "text": "\n".join(parts)})
    return out


def chunk_attack(source: str, data: bytes) -> list[dict]:
    objs = json.loads(data.decode("utf-8"))["objects"]
    names, keep = {}, []
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if tid is None:
            continue
        names[tid] = o.get("name", "")
        if ATTACK_PLATFORMS & set(o.get("x_mitre_platforms") or []):
            keep.append((tid, o))
    out = []
    for tid, o in sorted(keep, key=lambda x: x[0]):
        name = o.get("name", "")
        if "." in tid and tid.split(".")[0] in names:
            name = f"{names[tid.split('.')[0]]}: {name}"
        desc = CITATION.sub("", o.get("description", ""))
        out.append({"id": f"{source}::tech:{tid}", "source": source, "kind": "technique", "name": tid,
                    "text": f"{tid} {name}\n{desc}"})
    return out


def source_kind(source: str) -> str:
    if source.startswith("falcodoc_"):
        return "markdown"
    if source.startswith("rules_") or source == "lab_custom_rules_v1":
        return "rules"
    if source == "attack_enterprise":
        return "attack"
    raise ValueError(f"no chunker for source {source!r}")


def chunk_source(sid: str, data: bytes) -> list[dict]:
    """The chunks of one pinned source (by its ledger id); used by `corpus` and by the executor's B2 index (ADR-006)."""
    k = source_kind(sid)
    return (chunk_markdown(sid, data.decode("utf-8")) if k == "markdown" else
            chunk_rules(sid, data) if k == "rules" else chunk_attack(sid, data))


def corpus(raw_dir: str, ledger_path: str) -> list[dict]:
    from sentinelai.rag_fetch import read_tsv
    out = []
    for row in sorted(read_tsv(ledger_path), key=lambda r: r["id"]):
        sid = row["id"]
        with open(os.path.join(raw_dir, sid), "rb") as fh:
            data = fh.read()
        out += chunk_source(sid, data)
    ids = [c["id"] for c in out]
    if len(ids) != len(set(ids)):
        raise AssertionError("duplicate chunk ids")
    return out


# ---------------------------------------------------------------- gold resolution
def resolve(selector: list, chunks: list[dict]) -> list[str]:
    """[source, 'item:<name>' | 'heading:<text>' | 'contains:<text>' | 'technique:<id>'] -> chunk ids (>= 1)."""
    source, sel = selector
    kind, _, arg = sel.partition(":")
    pool = [c for c in chunks if c["source"] == source]
    if kind == "item":
        hit = [c for c in pool if c["kind"] in ("rule", "macro", "list") and c["name"] == arg]
    elif kind == "heading":
        hit = [c for c in pool if c["kind"] == "section" and c["name"] == arg]
    elif kind == "contains":
        hit = [c for c in pool if arg in c["text"]]
    elif kind == "technique":
        hit = [c for c in pool if c["kind"] == "technique" and c["name"] == arg]
    else:
        raise ValueError(f"unknown selector kind {kind!r}")
    if not hit:
        raise ValueError(f"gold selector resolves to no chunk: {selector}")
    return sorted(c["id"] for c in hit)


def build_ledger(questions: list[dict], chunks: list[dict]) -> list[dict]:
    rows = []
    for q in questions:
        gold = sorted({cid for sel in q["gold"] for cid in resolve(sel, chunks)})
        rows.append({"qid": q["qid"], "query": q["query"], "gold": gold})
    return rows


def ledger_text(rows: list[dict]) -> str:
    return "qid\tquery\tgold_chunk_ids\n" + "".join(f"{r['qid']}\t{r['query']}\t{';'.join(r['gold'])}\n" for r in rows)


# ---------------------------------------------------------------- BM25
class BM25:
    def __init__(self, chunks: list[dict], k1: float, b: float):
        self.ids = [c["id"] for c in chunks]
        self.k1, self.b = k1, b
        self.tf = [collections.Counter(tokens(c["text"])) for c in chunks]
        self.dl = [sum(t.values()) for t in self.tf]
        self.avgdl = sum(self.dl) / len(self.dl) if self.dl else 0.0
        df = collections.Counter()
        for t in self.tf:
            df.update(t.keys())
        n = len(chunks)
        self.idf = {w: math.log(1 + (n - d + 0.5) / (d + 0.5)) for w, d in df.items()}

    def rank(self, query: str) -> list[tuple[str, float]]:
        q = sorted(set(tokens(query)))
        scored = []
        for i, tf in enumerate(self.tf):
            s = 0.0
            for w in q:
                f = tf.get(w)
                if f:
                    s += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.dl[i] / self.avgdl))
            scored.append((self.ids[i], s))
        return sorted(scored, key=lambda x: (-x[1], x[0]))


def evaluate(rows: list[dict], index: BM25, top_k: int) -> list[dict]:
    out = []
    for r in rows:
        ranking = index.rank(r["query"])
        gold = set(r["gold"])
        first = next((i + 1 for i, (cid, s) in enumerate(ranking) if cid in gold and s > 0), None)
        out.append({"qid": r["qid"], "query": r["query"], "gold": r["gold"], "first_gold_rank": first,
                    "hit": first is not None and first <= top_k, "rr": round(1 / first, 4) if first else 0.0,
                    "top": [{"id": cid, "score": round(s, 4)} for cid, s in ranking[:top_k]]})
    return out


# ---------------------------------------------------------------- pre-registration guard
def _sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def git_state(paths: list[str], root: str = HERE) -> dict:
    g = lambda *a: subprocess.run(["git", "-C", root, *a], capture_output=True, text=True, timeout=30)  # noqa: E731
    st = {}
    for p in paths:
        tracked = g("ls-files", "--error-unmatch", p).returncode == 0
        st[os.path.relpath(p, root)] = {"sha256": _sha(p), "committed_unchanged":
                                        tracked and g("diff", "--quiet", "HEAD", "--", p).returncode == 0}
    head = g("rev-parse", "HEAD")
    return {"files": st, "git_head": head.stdout.strip() if head.returncode == 0 else None}


def run(raw_dir: str, sources_ledger: str, root: str = HERE, require_committed: bool = True) -> dict:
    from sentinelai.rag_fetch import verify
    bad = verify(raw_dir, sources_ledger)
    if bad:
        raise RuntimeError("corpus does not match rag/sources_ledger.tsv: " + "; ".join(bad[:5]))
    paths = [os.path.join(root, "rag", f) for f in ("questions.json", "bm25_config.json", "questions_ledger.tsv")]
    state = git_state(paths, root)
    if require_committed and not all(v["committed_unchanged"] for v in state["files"].values()):
        raise RuntimeError("questions / config / ledger must be committed and unchanged before the run (D-042)")
    with open(paths[1], encoding="utf-8") as fh:
        cfg = json.load(fh)
    if cfg != CONFIG:
        raise RuntimeError("rag/bm25_config.json differs from the code's CONFIG")
    with open(paths[0], encoding="utf-8") as fh:
        questions = json.load(fh)
    chunks = corpus(raw_dir, sources_ledger)
    rows = build_ledger(questions, chunks)
    with open(paths[2], encoding="utf-8") as fh:
        if fh.read() != ledger_text(rows):
            raise RuntimeError("questions_ledger.tsv does not re-resolve to the same gold chunks (chunker changed?)")
    res = evaluate(rows, BM25(chunks, cfg["k1"], cfg["b"]), cfg["top_k"])
    hits = sum(r["hit"] for r in res)
    th = cfg["threshold"]
    return {"questions": res, "hits": hits, "n": len(res), "mrr": round(sum(r["rr"] for r in res) / len(res), 4),
            "verdict": "PASS" if hits >= th["hits_at_least"] and len(res) == th["of"] else "FAIL",
            "threshold": th, "n_chunks": len(chunks),
            "chunks_by_source": dict(sorted(collections.Counter(c["source"] for c in chunks).items())),
            "corpus_ledger_sha256": _sha(sources_ledger), "preregistration": state, "config": cfg}


def render(res: dict) -> str:
    L = ["<!-- generated by sentinelai.rag_bm25; do not edit by hand -->", "# R3 — BM25 retrieval baseline (pre-registered)", "",
         f"**{res['hits']}/{res['n']}** questions with a gold document in the top {res['config']['top_k']} — threshold "
         f"≥ {res['threshold']['hits_at_least']}/{res['threshold']['of']} → **{res['verdict']}**. MRR {res['mrr']} "
         f"(reported, not judged). {res['n_chunks']} chunks; corpus ledger sha256 `{res['corpus_ledger_sha256'][:12]}…`; "
         f"pre-registered files committed unchanged: "
         f"{all(v['committed_unchanged'] for v in res['preregistration']['files'].values())}.", "",
         "| Q | hit | first gold rank | top 3 (chunk id) |", "|---|---|---|---|"]
    for r in res["questions"]:
        L.append(f"| {r['qid']} | {'yes' if r['hit'] else 'no'} | {r['first_gold_rank'] or '—'} | "
                 + "<br>".join(f"`{t['id']}`" for t in r["top"]) + " |")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("chunks", "config", "ledger", "run"))
    ap.add_argument("--raw", default=os.path.join(RAG, "raw"))
    ap.add_argument("--sources", default=os.path.join(RAG, "sources_ledger.tsv"))
    ap.add_argument("--dest", default=os.path.join("out", "rag"))
    ap.add_argument("--publish", action="store_true", help="also write rag/results/R3_bm25.{json,md} (tracked)")
    a = ap.parse_args(argv)
    if a.cmd == "config":
        with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(CONFIG, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print(f"wrote {CONFIG_PATH}")
        return 0
    chunks = corpus(a.raw, a.sources)
    if a.cmd == "chunks":
        for s, n in sorted(collections.Counter(c["source"] for c in chunks).items()):
            print(f"{s}\t{n}")
        print(f"total\t{len(chunks)}")
        return 0
    if a.cmd == "ledger":
        with open(QUESTIONS, encoding="utf-8") as fh:
            rows = build_ledger(json.load(fh), chunks)
        with open(LEDGER, "w", encoding="utf-8") as fh:
            fh.write(ledger_text(rows))
        for r in rows:
            print(f"{r['qid']}\t{len(r['gold'])} gold chunk(s)\t{'; '.join(r['gold'])}")
        return 0
    try:
        res = run(a.raw, a.sources)
    except RuntimeError as e:
        print(f"RAG-BM25: REFUSED — {e}", file=sys.stderr)
        return 2
    dests = [a.dest] + ([os.path.join(RAG, "results")] if a.publish else [])
    for d in dests:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "R3_bm25.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        with open(os.path.join(d, "R3_bm25.md"), "w", encoding="utf-8") as fh:
            fh.write(render(res))
    print(f"RAG-BM25: {res['hits']}/{res['n']} hits@{res['config']['top_k']} · MRR {res['mrr']} · {res['verdict']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
