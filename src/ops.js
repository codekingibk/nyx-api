// Decepticon-style engagement ops: OPPLAN objective tracker, finding ledger + report builders,
// and the RoE scope gate. All in-memory with TTLs — one Nyx API process holds the engagement state.

const TTL_MS = 24 * 3600 * 1000;
const MAX_PLANS = 200;
const MAX_FINDINGS_KEYS = 200;

function pruneMap(map, ttl = TTL_MS) {
  const now = Date.now();
  for (const [k, v] of map) {
    if (now - (v.touchedAt || 0) > ttl) map.delete(k);
  }
  while (map.size > MAX_PLANS) map.delete(map.keys().next().value);
}

/* ---------------------------------- OPPLAN -------------------------------- */

const STATUS_ALIASES = {
  pending: "pending",
  todo: "pending",
  open: "pending",
  queued: "pending",
  in_progress: "in_progress",
  "in-progress": "in_progress",
  progress: "in_progress",
  active: "in_progress",
  doing: "in_progress",
  started: "in_progress",
  passed: "passed",
  done: "passed",
  complete: "passed",
  completed: "passed",
  success: "passed",
  succeeded: "passed",
  verified: "passed",
  blocked: "blocked",
  failed: "blocked",
  fail: "blocked",
  stuck: "blocked",
  skipped: "skipped",
};
export const OBJECTIVE_STATUSES = ["pending", "in_progress", "passed", "blocked", "skipped"];

const plans = new Map(); // plan_id -> { items: [{id,title,status,note,createdAt,updatedAt}], seq, touchedAt }

function normStatus(s, fallback = "pending") {
  if (s == null || s === "") return fallback;
  const key = String(s).trim().toLowerCase().replace(/\s+/g, "_");
  const v = STATUS_ALIASES[key] || STATUS_ALIASES[key.replace(/_/g, "-")];
  if (!v) throw new Error(`invalid objective status "${s}" — use one of: ${OBJECTIVE_STATUSES.join(", ")}`);
  return v;
}

function planView(planId, plan) {
  const items = plan ? plan.items : [];
  const counts = {};
  for (const st of OBJECTIVE_STATUSES) counts[st] = 0;
  for (const it of items) counts[it.status] = (counts[it.status] || 0) + 1;
  const esc = (s) => String(s || "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
  const table = items.length
    ? ["| ID | Status | Objective | Note |", "| --- | --- | --- | --- |", ...items.map((it) => `| ${it.id} | ${it.status} | ${esc(it.title)} | ${esc(it.note)} |`)].join("\n")
    : "(empty plan — add objectives with action=add)";
  const done = counts.passed + counts.skipped;
  return {
    plan_id: planId,
    objectives: items,
    counts,
    progress: `${done}/${items.length} done`,
    table,
    updated_at: plan ? new Date(plan.touchedAt).toISOString() : null,
  };
}

export function opplan({ action = "get", plan_id = "default", id = "", title = "", status = "", note = "", objectives = [], rename = "" } = {}) {
  pruneMap(plans);
  const pid = String(plan_id || "default").trim().slice(0, 64) || "default";
  const act = String(action || "get").trim().toLowerCase();
  let plan = plans.get(pid);
  const ensure = () => {
    if (!plan) plan = { items: [], seq: 0, touchedAt: Date.now() };
    plan.touchedAt = Date.now();
    plans.set(pid, plan);
    return plan;
  };
  const nextId = () => {
    const p = ensure();
    let n = p.seq + 1;
    while (p.items.some((it) => it.id === `O${n}`)) n++;
    p.seq = n;
    return `O${n}`;
  };

  if (act === "get" || act === "list" || act === "show") return planView(pid, plan);
  if (act === "reset" || act === "clear") {
    plans.delete(pid);
    return planView(pid, null);
  }
  if (act === "set") {
    plan = { items: [], seq: 0, touchedAt: Date.now() };
    plans.set(pid, plan);
    const list = Array.isArray(objectives) && objectives.length ? objectives : title ? [{ title, status, note }] : [];
    for (const o of list) {
      const t = typeof o === "string" ? o : o?.title || o?.objective || "";
      if (!String(t).trim()) continue;
      const oid = (o && o.id ? String(o.id) : "") || nextId();
      if (!/^[A-Za-z0-9_-]{1,16}$/.test(oid)) throw new Error("objective id must be 1-16 chars of letters/digits/_/-");
      plan.items.push({ id: oid, title: String(t).trim().slice(0, 300), status: normStatus(o?.status, "pending"), note: String(o?.note || "").slice(0, 500), createdAt: Date.now(), updatedAt: Date.now() });
    }
    return planView(pid, plan);
  }
  if (act === "add" || act === "append") {
    const p = ensure();
    const list = Array.isArray(objectives) && objectives.length ? objectives : title ? [{ title, status, note }] : [];
    if (!list.length) throw new Error("action=add needs title or objectives[]");
    for (const o of list) {
      const t = typeof o === "string" ? o : o?.title || o?.objective || "";
      if (!String(t).trim()) continue;
      const oid = (o && o.id ? String(o.id) : "") || nextId();
      if (!/^[A-Za-z0-9_-]{1,16}$/.test(oid)) throw new Error("objective id must be 1-16 chars of letters/digits/_/-");
      if (p.items.some((it) => it.id === oid)) throw new Error(`objective ${oid} already exists — use action=update`);
      p.items.push({ id: oid, title: String(t).trim().slice(0, 300), status: normStatus(o?.status, "pending"), note: String(o?.note || "").slice(0, 500), createdAt: Date.now(), updatedAt: Date.now() });
    }
    return planView(pid, p);
  }
  if (act === "update") {
    const p = ensure();
    if (!id) throw new Error("action=update needs id");
    const it = p.items.find((x) => x.id.toLowerCase() === String(id).toLowerCase());
    if (!it) throw new Error(`objective "${id}" not found — ${p.items.length ? p.items.map((x) => x.id).join(", ") : "plan is empty"}`);
    if (status !== "") it.status = normStatus(status);
    if (title !== "") it.title = String(title).trim().slice(0, 300);
    if (note !== "") it.note = String(note).slice(0, 500);
    it.updatedAt = Date.now();
    return { ...planView(pid, p), updated: it.id };
  }
  if (act === "rm" || act === "remove" || act === "delete") {
    const p = ensure();
    if (!id) throw new Error("action=remove needs id");
    const before = p.items.length;
    p.items = p.items.filter((x) => x.id.toLowerCase() !== String(id).toLowerCase());
    if (p.items.length === before) throw new Error(`objective "${id}" not found`);
    return planView(pid, p);
  }
  throw new Error(`unknown opplan action "${action}" — use get, set, add, update, remove, reset`);
}

/* --------------------------------- findings ------------------------------- */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SEV_ALIASES = { crit: "critical", high: "high", med: "medium", moderate: "medium", medium: "medium", low: "low", info: "info", informational: "info", none: "info" };
const FINDING_STATUSES = ["unverified", "verified", "rejected", "likely"];

const findingLedgers = new Map(); // key -> {seq, items, touchedAt}
const MAX_FINDINGS = 100;

function normSeverity(s) {
  const k = String(s || "").trim().toLowerCase();
  const v = SEV_ALIASES[k];
  if (!v) throw new Error(`invalid severity "${s}" — use one of: ${SEVERITIES.join(", ")}`);
  return v;
}

function findingView(ledgerKey, ledger) {
  const items = ledger ? ledger.items : [];
  const counts = {};
  for (const s of SEVERITIES) counts[s] = 0;
  for (const f of items) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const esc = (s) => String(s || "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
  const table = items.length
    ? ["| ID | Severity | Status | Verdict | Finding | Target |", "| --- | --- | --- | --- | --- | --- |", ...items.map((f) => `| ${f.id} | ${f.severity} | ${f.status} | ${f.verdict || "-"} | ${esc(f.title)} | ${esc(f.target)} |`)].join("\n")
    : "(no findings recorded — add with action=add)";
  return { engagement: ledgerKey, findings: items, counts, total: items.length, table };
}

function ensureLedger(key) {
  let l = findingLedgers.get(key);
  if (!l) l = { seq: 0, items: [], touchedAt: Date.now() };
  l.touchedAt = Date.now();
  findingLedgers.set(key, l);
  while (findingLedgers.size > MAX_FINDINGS_KEYS) findingLedgers.delete(findingLedgers.keys().next().value);
  return l;
}

export function findingsList({ engagement = "default" } = {}) {
  const key = String(engagement || "default").trim().slice(0, 64) || "default";
  pruneMap(findingLedgers, TTL_MS * 3);
  return findingView(key, findingLedgers.get(key));
}

export function findingAdd({ engagement = "default", title = "", severity = "", cvss = null, target = "", evidence = "", repro = "", impact = "", remediation = "", cve = "", refs = [] } = {}) {
  const key = String(engagement || "default").trim().slice(0, 64) || "default";
  pruneMap(findingLedgers, TTL_MS * 3);
  if (!String(title || "").trim()) throw new Error("finding title is required");
  const sev = normSeverity(severity || "medium");
  let score = null;
  if (cvss !== null && cvss !== "" && cvss !== undefined) {
    score = Number(cvss);
    if (!Number.isFinite(score) || score < 0 || score > 10) throw new Error("cvss must be a number 0-10");
  }
  const l = ensureLedger(key);
  if (l.items.length >= MAX_FINDINGS) throw new Error("finding ledger is full (100) — reset or remove one");
  l.seq++;
  const f = {
    id: `F${l.seq}`,
    title: String(title).trim().slice(0, 240),
    severity: sev,
    cvss: score,
    cve: String(cve || "").slice(0, 40),
    target: String(target || "").slice(0, 300),
    evidence: String(evidence || "").slice(0, 8000),
    repro: String(repro || "").slice(0, 4000),
    impact: String(impact || "").slice(0, 2000),
    remediation: String(remediation || "").slice(0, 2000),
    refs: Array.isArray(refs) ? refs.slice(0, 10).map((x) => String(x).slice(0, 300)) : [],
    status: "unverified",
    verdict: null,
    confidence: null,
    verification: null,
    verified_by: null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  l.items.push(f);
  return { ...findingView(key, l), added: f };
}

export function findingUpdate({ engagement = "default", id = "", status = "", verdict = null, confidence = null, verification = null, verified_by = null, remediation = "", severity = "", cvss = undefined } = {}) {
  const key = String(engagement || "default").trim().slice(0, 64) || "default";
  const l = findingLedgers.get(key);
  if (!l) throw new Error(`no findings in engagement "${key}"`);
  const f = l.items.find((x) => x.id.toLowerCase() === String(id).toLowerCase());
  if (!f) throw new Error(`finding "${id}" not found — ${l.items.map((x) => x.id).join(", ")}`);
  if (status) {
    const st = String(status).trim().toLowerCase();
    if (!FINDING_STATUSES.includes(st)) throw new Error(`invalid finding status "${status}" — use one of: ${FINDING_STATUSES.join(", ")}`);
    f.status = st;
  }
  if (verdict !== null && verdict !== undefined) f.verdict = String(verdict).slice(0, 40);
  if (confidence !== null && confidence !== undefined) f.confidence = String(confidence).slice(0, 40);
  if (verification !== null && verification !== undefined) f.verification = String(verification).slice(0, 6000);
  if (verified_by) f.verified_by = String(verified_by).slice(0, 120);
  if (remediation) f.remediation = String(remediation).slice(0, 2000);
  if (severity) f.severity = normSeverity(severity);
  if (cvss !== undefined) {
    const score = Number(cvss);
    if (!Number.isFinite(score) || score < 0 || score > 10) throw new Error("cvss must be a number 0-10");
    f.cvss = score;
  }
  f.updated_at = new Date().toISOString();
  l.touchedAt = Date.now();
  return { ...findingView(key, l), updated: f };
}

/** Render the engagement report: markdown + SARIF 2.1.0. */
export function findingReport({ engagement = "default", author = "Nyx", target = "" } = {}) {
  const key = String(engagement || "default").trim().slice(0, 64) || "default";
  const view = findingsList({ engagement: key });
  const items = view.findings;
  const date = new Date().toISOString().slice(0, 10);
  const md = [];
  md.push(`# NYX Engagement Report — ${key}`);
  md.push("");
  md.push(`Date: ${date}${target ? ` · Target: ${target}` : ""} · Author: ${author} · Findings: ${items.length}`);
  md.push("");
  md.push("## Summary");
  md.push("");
  md.push("| Severity | Count |", "| --- | --- |");
  for (const s of SEVERITIES) md.push(`| ${s} | ${view.counts[s] || 0} |`);
  md.push("");
  md.push(view.table);
  md.push("");
  if (items.length) {
    md.push("## Findings");
    md.push("");
    for (const f of items) {
      md.push(`### ${f.id} — ${f.title} (${f.severity.toUpperCase()}${f.cvss != null ? `, CVSS ${f.cvss}` : ""})`);
      md.push("");
      md.push(`- Status: ${f.status}${f.verdict ? ` · Verdict: ${f.verdict}` : ""}${f.confidence ? ` · Confidence: ${f.confidence}` : ""}`);
      if (f.target) md.push(`- Target: ${f.target}`);
      if (f.cve) md.push(`- CVE: ${f.cve}`);
      if (f.verified_by) md.push(`- Verified by: ${f.verified_by}`);
      md.push("");
      if (f.impact) { md.push("**Impact**", "", f.impact, ""); }
      if (f.evidence) { md.push("**Evidence**", "", "```", f.evidence.replace(/```/g, "'''"), "```", ""); }
      if (f.repro) { md.push("**Reproduction**", "", f.repro, ""); }
      if (f.verification) { md.push("**Verification**", "", f.verification, ""); }
      if (f.remediation) { md.push("**Remediation**", "", f.remediation, ""); }
      if (f.refs.length) { md.push("**References**", "", ...f.refs.map((r) => `- ${r}`), ""); }
    }
  }
  const markdown = md.join("\n").trim() + "\n";

  const level = (s) => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");
  const ruleKey = (f) => `${(f.cve || f.title).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || f.id}`;
  const rulesMap = new Map();
  for (const f of items) {
    const id = ruleKey(f);
    if (!rulesMap.has(id)) rulesMap.set(id, {
      id,
      name: f.title.replace(/[^A-Za-z0-9 _.-]/g, "").slice(0, 120) || f.id,
      shortDescription: { text: f.title.slice(0, 180) },
      fullDescription: { text: (f.impact || f.title).slice(0, 1000) },
      defaultConfiguration: { level: level(f.severity) },
      properties: { severity: f.severity, tags: ["security", f.severity] },
    });
  }
  const results = items.map((f) => ({
    ruleId: ruleKey(f),
    level: level(f.severity),
    message: { text: `${f.title}${f.target ? ` at ${f.target}` : ""} — ${f.status}${f.verdict ? ` (${f.verdict})` : ""}`.slice(0, 500) },
    locations: f.target ? [{ physicalLocation: { artifactLocation: { uri: f.target.replace(/\s+/g, "%20").slice(0, 400) } } }] : undefined,
    properties: { finding_id: f.id, severity: f.severity, cvss: f.cvss, status: f.status, verdict: f.verdict, verified: f.status === "verified" },
  }));
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "nyx-agent", informationUri: "https://nyx-agenthq.vercel.app", version: "3.0.0", rules: [...rulesMap.values()] } },
      automationDetails: { id: `nyx-engagement/${key}`, description: { text: "NYX engagement findings" } },
      originalUriBaseIds: undefined,
      results,
      properties: { engagement: key, generated: new Date().toISOString(), counts: view.counts },
    }],
  };
  return { engagement: key, total: items.length, counts: view.counts, markdown, sarif };
}

/* ------------------------------- RoE scope gate ---------------------------- */

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const EXCLUDE_TLDS = new Set(["txt", "php", "html", "htm", "js", "mjs", "json", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "pdf", "xml", "yml", "yaml", "md", "py", "sh", "exe", "dll", "zip", "tar", "gz", "tgz", "log", "conf", "ini", "csv", "sql", "db", "bak", "env", "asp", "aspx", "jsp", "do", "cgi", "old", "tmp", "swp", "lock", "map", "ico", "woff", "woff2", "ttf", "eot", "mp3", "mp4", "wav", "so", "bin", "dat", "local", "internal", "arpa"]);

function ipToInt(ip) {
  const p = ip.split(".").map((x) => Number(x));
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function ipMatches(ip, rule) {
  if (IPV4_RE.test(rule)) return ip === rule;
  const [net, bitsRaw] = rule.split("/");
  if (!IPV4_RE.test(net)) return false;
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const a = ipToInt(ip);
  const b = ipToInt(net);
  if (a === null || b === null) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (a & mask) === (b & mask);
}

function ruleMatches(hostRaw, ruleRaw) {
  const host = String(hostRaw || "").trim().toLowerCase().replace(/\.$/, "");
  const rule = String(ruleRaw || "").trim().toLowerCase().replace(/\.$/, "");
  if (!host || !rule) return false;
  if (IPV4_RE.test(host) || rule.includes("/")) return ipMatches(host, rule);
  const base = rule.startsWith("*.") ? rule.slice(2) : rule;
  if (host === base) return true;
  return host.endsWith("." + base);
}

function normScope(allow, deny) {
  const arr = (x) => (Array.isArray(x) ? x : typeof x === "string" ? x.split(/[\s,]+/) : []).map((s) => String(s).trim().toLowerCase()).filter(Boolean).slice(0, 200);
  return { allow: [...new Set(arr(allow))], deny: [...new Set(arr(deny))] };
}

let globalRoe = null; // { allow, deny, setAt, expiresAt }

export function setRoeScope({ allow, deny = [], ttl_minutes = 480, scope = "global" } = {}) {
  const s = normScope(allow, deny);
  if (!s.allow.length) throw new Error("allow must list at least one authorized domain, IP, CIDR or *.domain");
  const ttl = Number(ttl_minutes);
  const obj = { ...s, setAt: Date.now(), expiresAt: Date.now() + (Number.isFinite(ttl) && ttl > 0 ? Math.min(ttl, 24 * 60) : 480) * 60000 };
  if (scope === "global") globalRoe = obj;
  return { active: true, allow: obj.allow, deny: obj.deny, expires_at: new Date(obj.expiresAt).toISOString() };
}

export function getRoeScope() {
  if (!globalRoe) return { active: false, allow: [], deny: [], expires_at: null };
  if (Date.now() > globalRoe.expiresAt) { globalRoe = null; return { active: false, allow: [], deny: [], expires_at: null }; }
  return { active: true, allow: globalRoe.allow, deny: globalRoe.deny, expires_at: new Date(globalRoe.expiresAt).toISOString() };
}

export function clearRoeScope() {
  globalRoe = null;
  return { active: false, allow: [], deny: [], expires_at: null };
}

/** Effective scope for the current request: request scope (body.scope) wins over the tool-set global scope. */
export function effectiveScope(requestScope) {
  if (requestScope && typeof requestScope === "object") {
    const s = normScope(requestScope.allow, requestScope.deny);
    if (s.allow.length) return { active: true, allow: s.allow, deny: s.deny, source: "request" };
  }
  const g = getRoeScope();
  return g.active ? { ...g, source: "roe_scope" } : null;
}

export function checkRoeTarget(target, scope) {
  const raw = String(target || "").trim().toLowerCase().replace(/\.$/, "");
  if (!raw) return { allowed: true, target: raw, matched: null };
  const host = raw.includes("/") && !IPV4_RE.test(raw.split("/")[0]) ? raw.split("/")[0] : raw;
  if (scope.deny.some((r) => ruleMatches(host, r))) return { allowed: false, target: host, matched: "deny", rule: scope.deny.find((r) => ruleMatches(host, r)) };
  const rule = scope.allow.find((r) => ruleMatches(host, r));
  if (rule) return { allowed: true, target: host, matched: "allow", rule };
  return { allowed: false, target: host, matched: null, reason: "not in authorized scope" };
}

export function roeScopeAction({ action = "get", allow, deny = [], ttl_minutes, target = "", targets = [] } = {}) {
  const act = String(action || "get").trim().toLowerCase();
  if (act === "get" || act === "status") return getRoeScope();
  if (act === "set") return setRoeScope({ allow, deny, ttl_minutes });
  if (act === "clear" || act === "reset") return clearRoeScope();
  if (act === "check") {
    const g = getRoeScope();
    if (!g.active) return { active: false, note: "no RoE scope set — every target is allowed until a scope is set", results: [] };
    const list = [...(Array.isArray(targets) ? targets : []), ...(target ? [target] : [])].map((t) => String(t)).filter(Boolean);
    if (!list.length) throw new Error("action=check needs target or targets[]");
    const results = list.map((t) => checkRoeTarget(t, g));
    return { active: true, allowed: results.every((r) => r.allowed), results };
  }
  throw new Error(`unknown roe_scope action "${action}" — use get, set, check, clear`);
}

/* --------------------------- tool target extraction ------------------------ */

const ACTIVE_GROUPS = new Set(["network", "web", "services", "kali", "recon"]);
const SKIP_ARG_KEYS = new Set([
  "query", "search", "keyword", "keywords", "dork", "payload", "body", "data", "header", "headers", "user_agent", "ua",
  "method", "path", "file", "filename", "files", "wordlist", "wordlist_path", "list", "regex", "pattern", "title",
  "description", "note", "notes", "reason", "comment", "text", "prompt", "system", "password", "passwords", "username",
  "user", "token", "cookie", "key", "secret", "hash", "hashes", "encoding", "algorithm", "type", "mode", "format", "output",
  "output_format", "exploit", "script", "code", "command_name",
]);

/** Pull target-like hosts (hostnames, IPs, CIDRs) out of a tool call's arguments. */
export function extractTargets(args, depth = 0) {
  const found = new Set();
  if (depth > 6 || args == null) return found;
  if (typeof args === "string") {
    const s = args;
    const urls = s.match(/https?:\/\/[^\s"'<>`)\]}]+/gi) || [];
    for (const u of urls) {
      try {
        const h = new URL(u).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
        if (h && (IPV4_RE.test(h) || h.includes("."))) found.add(h);
      } catch { /* ignore */ }
    }
    const rest = s.replace(/https?:\/\/[^\s"'<>`)\]}]+/gi, " ");
    for (const m of rest.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g) || []) found.add(m);
    const ipStripped = rest.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g, " ");
    for (const m of ipStripped.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi) || []) {
      const host = m.toLowerCase().replace(/\.$/, "");
      const tld = host.split(".").pop();
      if (EXCLUDE_TLDS.has(tld)) continue;
      found.add(host);
    }
    return found;
  }
  if (Array.isArray(args)) {
    for (const x of args) for (const t of extractTargets(x, depth + 1)) found.add(t);
    return found;
  }
  if (typeof args === "object") {
    for (const [k, v] of Object.entries(args)) {
      const key = k.toLowerCase();
      if (SKIP_ARG_KEYS.has(key)) continue;
      if (typeof v === "string" || Array.isArray(v) || (v && typeof v === "object")) {
        for (const t of extractTargets(v, depth + 1)) found.add(t);
      }
    }
  }
  return found;
}

/** RoE gate for one tool call. Returns null if allowed, else a violation message. */
export function roeViolation(tool, args, scope) {
  if (!scope || !scope.active || !tool) return null;
  if (!ACTIVE_GROUPS.has(tool.group)) return null;
  const targets = [...extractTargets(args || {})];
  if (!targets.length) return null;
  const blocked = targets.filter((t) => !checkRoeTarget(t, scope).allowed);
  if (!blocked.length) return null;
  return `Blocked by RoE scope (${scope.source || "scope"}): out-of-scope target${blocked.length > 1 ? "s" : ""} ${blocked.slice(0, 6).join(", ")} — authorized: ${scope.allow.slice(0, 8).join(", ")}${scope.allow.length > 8 ? ", ..." : ""}`;
}
