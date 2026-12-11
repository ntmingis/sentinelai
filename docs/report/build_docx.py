#!/usr/bin/env python3
"""Build the capstone report .docx from docs/report/CAPSTONE_REPORT.md (single source of text).

Run via `make report` (fills ⟦auto⟧ slots, then calls this with the SYSTEM python3, which has python-docx):
    python3 docs/report/build_docx.py [--src docs/report/build/CAPSTONE_REPORT.filled.md]
Author identity comes from docs/report/author.PRIVATE.json (git-ignored); output goes to
docs/report/build/ (git-ignored, it contains that identity). `<!-- include: path -->` embeds another
generated markdown file (e.g. docs/M2_FINDINGS.md) with its headings pushed down two levels.
Supported markdown: #/##/### headings, paragraphs, `- ` bullets, `> ` notes, pipe tables, **bold**, `code`.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")


def runs(par, text: str) -> None:
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            par.add_run(part[2:-2]).bold = True
        elif part.startswith("`") and part.endswith("`"):
            r = par.add_run(part[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(9.5)
        else:
            par.add_run(part)


def shade(cell, hex_fill: str) -> None:
    tc = cell._tc.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), hex_fill)
    tc.append(sh)


def table(doc, rows: list[str]) -> None:
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    cells = [c for c in cells if not all(re.fullmatch(r":?-{3,}:?", x) for x in c)]
    n = max(len(c) for c in cells)
    t = doc.add_table(rows=len(cells), cols=n)
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(cells):
        for j in range(n):
            cell = t.cell(i, j)
            p = cell.paragraphs[0]
            runs(p, row[j] if j < len(row) else "")
            for r in p.runs:
                r.font.size = Pt(9)
                if i == 0:
                    r.bold = True
            if i == 0:
                shade(cell, "D9E2F3")
    doc.add_paragraph()


def expand(lines: list[str], depth: int = 0) -> list[str]:
    out = []
    for ln in lines:
        m = re.match(r"\s*<!--\s*include:\s*(\S+)\s*-->", ln)
        if m and depth == 0:
            with open(os.path.join(ROOT, m.group(1)), encoding="utf-8") as fh:
                sub = [l for l in fh.read().splitlines() if not l.startswith("<!--")]
            out += [("##" + l) if l.startswith("#") else l for l in expand(sub, 1)]
        elif not ln.lstrip().startswith("<!--"):
            out.append(ln)
    return out


def set_core(doc, who: dict, title: str, meta: bool) -> None:
    """Document properties follow the owner's author file (P7, D-065); never python-docx's default 'python-docx'.
    Without meta (N6 eval reports) the author fields stay empty: no identity in the file."""
    cp = doc.core_properties
    name = who.get("author", "") if meta else ""
    cp.author, cp.last_modified_by = name, name
    cp.title, cp.comments, cp.keywords, cp.subject = title, "", "", ""


def build(src: str, author_file: str, out_path: str, meta: bool = True) -> str:
    with open(src, encoding="utf-8") as fh:
        lines = expand(fh.read().splitlines())
    who = {}
    if os.path.exists(author_file):
        with open(author_file, encoding="utf-8") as fh:
            who = json.load(fh)
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(11)
    for name, size in (("Title", 22), ("Heading 1", 15), ("Heading 2", 13), ("Heading 3", 12), ("Heading 4", 11)):
        doc.styles[name].font.name = "Calibri"
        doc.styles[name].font.size = Pt(size)
    i, para, title, with_meta = 0, [], "", meta

    def flush():
        if para:
            runs(doc.add_paragraph(), " ".join(x.strip() for x in para))
            para.clear()

    while i < len(lines):
        ln = lines[i]
        h = re.match(r"^(#{1,6})\s+(.*)", ln)
        if h:
            flush()
            lvl = len(h.group(1))
            if lvl == 1 and not doc.paragraphs:
                doc.add_heading(h.group(2), level=0)
                title = re.sub(r"[*`]", "", h.group(2)).strip()
                if not with_meta:  # N6 eval reports: no author line, no build date (deterministic, no identity)
                    i += 1
                    continue
                meta = doc.add_paragraph()
                meta.add_run(f"Tác giả: {who.get('author', '[owner điền]')}")
                if who.get("email"):
                    meta.add_run(f" · {who['email']}")
                meta.add_run(f" · Bản dựng: {datetime.date.today().isoformat()}")
            else:
                doc.add_heading(h.group(2), level=min(lvl - 1, 4) if lvl > 1 else 1)
        elif ln.startswith("|"):
            flush()
            block = []
            while i < len(lines) and lines[i].startswith("|"):
                block.append(lines[i])
                i += 1
            table(doc, block)
            continue
        elif ln.startswith(">"):
            flush()
            text = ln.lstrip("> ").strip()
            # a quoted line ending mid-sentence continues on the next '>' line
            while i + 1 < len(lines) and lines[i + 1].startswith(">") and not re.search(r"[.:)\]]\s*$", text):
                i += 1
                text += " " + lines[i].lstrip("> ").strip()
            p = doc.add_paragraph()
            runs(p, text)
            for r in p.runs:
                r.italic = True
                r.font.color.rgb = RGBColor(0x55, 0x55, 0x55)
        elif re.match(r"^\s*- ", ln):
            flush()
            text = re.sub(r"^\s*- ", "", ln)
            while i + 1 < len(lines) and re.match(r"^\s{2,}\S", lines[i + 1]) and not re.match(r"^\s*- ", lines[i + 1]):
                i += 1
                text += " " + lines[i].strip()
            runs(doc.add_paragraph(style="List Bullet"), text)
        elif re.match(r"^-{3,}\s*$", ln) or not ln.strip():
            flush()
        else:
            para.append(ln)
        i += 1
    flush()
    set_core(doc, who, title, with_meta)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    doc.save(out_path)
    return out_path


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Build the capstone .docx (local only).")
    ap.add_argument("--src", default=os.path.join(HERE, "build", "CAPSTONE_REPORT.filled.md"),
                    help="filled markdown from `python -m sentinelai.report_fill` (make report)")
    ap.add_argument("--out", default=os.path.join(HERE, "build", "SentinelAI_Capstone_Report_DRAFT.docx"))
    ap.add_argument("--no-meta", action="store_true", help="omit author/date line (N6 eval reports)")
    a = ap.parse_args()
    if not os.path.exists(a.src):
        raise SystemExit(f"{a.src} missing: run `make report` (fills the ⟦auto⟧ slots first)")
    out = build(a.src, os.path.join(HERE, "author.PRIVATE.json"), a.out, meta=not a.no_meta)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
