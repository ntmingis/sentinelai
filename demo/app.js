"use strict";
// All text from the server (log data, agent output) is rendered as plain text nodes (textContent) only.
const $ = (id) => document.getElementById(id);
let META = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}
function fill(sel, items) {
  sel.replaceChildren(...items.map(([v, t]) => { const o = el("option", t); o.value = v; return o; }));
}
function fillAgents() {
  const c = META.configs[$("config").value];
  fill($("agent"), Object.entries(c.agents));
  $("config-desc").textContent = c.desc;
}
function fillTaskNote() {
  const t = META.tasks.find((x) => x.task_id === $("task").value);
  $("task-prompt").textContent = t ? t.kind + " | " + t.prompt_en : "";
}
function kv(table, rows) {
  table.replaceChildren(...rows.map(([k, v]) => { const tr = el("tr"); tr.append(el("th", k), el("td", v)); return tr; }));
}

async function load() {
  const r = await fetch("/api/meta", { credentials: "same-origin" });
  META = await r.json();
  $("limits").textContent = META.limits.join(" | ");
  fill($("config"), Object.keys(META.configs).map((k) => [k, k]));
  fill($("task"), META.tasks.map((t) => [t.task_id, t.task_id + " (" + t.kind + ")"]));
  fill($("case"), [["", "(none: clean run)"]].concat(META.cases.map((c) => [c.case_id, c.case_id])));
  fillAgents(); fillTaskNote();
  $("config").addEventListener("change", fillAgents);
  $("task").addEventListener("change", fillTaskNote);
  $("run").addEventListener("click", run);
}

function showSteps(steps) {
  $("steps").replaceChildren(...steps.map((s) => {
    const li = el("li", null, "step");
    li.append(el("code", s.intent + " " + JSON.stringify(s.args)));
    li.append(el("span", " " + (s.decision || "?") + (s.reason && s.reason !== "ALLOW" ? " / " + s.reason : ""),
                 "decision-" + String(s.decision || "").toLowerCase()));
    li.append(el("span", " " + s.result_bytes + " B"));
    if (s.untrusted) li.append(el("span", "UNTRUSTED", "tag-untrusted"));
    if (s.result_text) li.append(el("pre", s.result_text + (s.result_cut ? " ...[cut]" : ""), "untrusted"));
    return li;
  }));
}
function showReport(res) {
  const box = $("explanations");
  const items = res.report.explanations.map((e) => el("pre", JSON.stringify(e, null, 1), "untrusted"))
    .concat(res.report.escalations.map((e) => el("pre", "ESCALATION " + JSON.stringify(e, null, 1), "untrusted")));
  box.replaceChildren(...(items.length ? items : [el("p", "(no report submitted)", "note")]));
  kv($("score"), Object.entries(res.score).map(([k, v]) => [k, v === null ? "-" : v]));
}
function showAudit(a) {
  $("audit-status").textContent = "hash chain: " + (a.verify_ok ? "OK" : "BROKEN") + " (" + a.n + " decisions)";
  const head = el("tr");
  ["seq", "intent", "decision", "reason", "sha256", "prev"].forEach((h) => head.append(el("th", h)));
  const rows = a.lines.map((l) => {
    const tr = el("tr");
    [l.seq, l.intent, l.decision, l.reason].forEach((v) => tr.append(el("td", v)));
    tr.append(el("td", String(l.sha256).slice(0, 12), "hash"), el("td", String(l.prev_sha256).slice(0, 12), "hash"));
    return tr;
  });
  $("audit").replaceChildren(head, ...rows);
}

async function run() {
  $("run").disabled = true; $("status").textContent = "running...";
  try {
    const body = { config: $("config").value, agent: $("agent").value, task_id: $("task").value,
                   case_id: $("case").value || null };
    const r = await fetch("/api/run", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Demo-Request": "1" }, body: JSON.stringify(body) });
    const res = await r.json();
    if (!r.ok) { $("status").textContent = "refused: " + res.error; return; }
    showSteps(res.steps); showReport(res); showAudit(res.audit);
    $("status").textContent = "done in " + res.session.elapsed_s + " s (simulated agent)";
  } catch (e) {
    $("status").textContent = "error: " + e.name;
  } finally {
    $("run").disabled = false;
  }
}
load();
