// Prexzy APIs client — the free, keyless AI pool at https://prexzyapis.com (92 AI endpoints).
// Used by sub-agents (fresh-context specialists) and the prexzy_* tools.
import { PREXZY_AI_ENDPOINTS, PREXZY_BASE_URL } from "./prexzy-catalog.js";

const BASE = (process.env.PREXZY_BASE_URL || PREXZY_BASE_URL).replace(/\/+$/, "");
const COOLDOWN_MS = 3 * 60 * 1000;
const CHAT_KINDS = new Set(["chat"]);
const USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) nyx-agent/3.1";

// Prexzy sits behind nginx with an 8 KB request-line limit, and its endpoints carry the prompt
// in the query string. URLSearchParams percent-encodes far too aggressively for multi-KB prompts
// (colons, commas, slashes triple in size), so encode query values minimally like qasim.ts:
// keep RFC 3986 query-safe chars literal, spaces as "+", percent-encode only what must be encoded.
// Literal plus, ampersand, equals, hash and percent are always encoded so they are never misread.
const QUERY_SAFE = /[A-Za-z0-9\-._~!$()*,;:@/?]/;

export function encodePrexzyQueryValue(value) {
  const s = typeof value === "string" ? value.toWellFormed() : String(value ?? "").toWellFormed();
  let out = "";
  for (const ch of s) {
    if (ch === " ") out += "+";
    else if (ch === "'") out += "%27"; // encodeURIComponent leaves ' alone; encode it explicitly
    else if (QUERY_SAFE.test(ch)) out += ch;
    else out += encodeURIComponent(ch);
  }
  return out;
}

/** Exact encoded length of `param=value` in a Prexzy query string (what fitQueryValue caps). */
export function prexzyQueryLength(param, value) {
  return `${encodeURIComponent(String(param || "prompt"))}=${encodePrexzyQueryValue(value)}`.length;
}

const runtime = new Map();
function rt(path) {
  let s = runtime.get(path);
  if (!s) {
    s = { ok: 0, fails: 0, ewmaMs: null, lastMs: null, cooldownUntil: 0, lastError: null, lastAt: 0 };
    runtime.set(path, s);
  }
  return s;
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    if (signal) {
      if (signal.aborted) { clearTimeout(t); reject(new Error("aborted")); return; }
      signal.addEventListener("abort", () => { clearTimeout(t); reject(new Error("aborted")); }, { once: true });
    }
  });
}

/** Extract the assistant text from the many JSON shapes the pool's endpoints return. */
function extractText(j) {
  if (typeof j === "string") return j.trim();
  if (!j || typeof j !== "object") return "";
  if (Array.isArray(j.choices) && j.choices[0]?.message?.content) return String(j.choices[0].message.content).trim();
  if (typeof j.code === "string" && j.code.trim() && (j.language || j.explanation)) {
    return [j.title ? `# ${j.title}` : "", j.language ? `(${j.language})` : "", "```", j.code, "```", j.explanation || ""].filter(Boolean).join("\n").trim();
  }
  if (typeof j.image_url === "string" && j.image_url.trim()) return j.image_url.trim();
  const keys = ["response", "answer", "reply", "text", "result", "message", "output", "content", "data", "story", "explanation", "url"];
  for (const k of keys) {
    if (!(k in j)) continue;
    const v = j[k];
    if (typeof v === "string" && v.trim()) return v.trim();
    if (Array.isArray(v)) {
      const parts = v.map((x) => (typeof x === "string" ? x : x && typeof x === "object" ? (x.text || x.content || x.response || "") : "")).filter(Boolean);
      if (parts.length) return parts.join("\n").trim();
      if (v.length && v[0] && typeof v[0] === "object" && v[0].text) return String(v[0].text).trim();
    }
    if (v && typeof v === "object") {
      const inner = extractText(v);
      if (inner) return inner;
    }
  }
  return "";
}

function entryScore(e, preferred = null) {
  const s = rt(e.path);
  const now = Date.now();
  if (s.cooldownUntil > now) return null;
  const verifiedOk = Boolean(e.verified && e.verified.ok);
  const baseMs = s.ewmaMs ?? (verifiedOk && e.verified.ms ? e.verified.ms : 45000);
  let score = Math.max(1000, baseMs);
  score += verifiedOk ? -8000 : 15000;
  if (s.ok > 0) score -= 4000;
  score += Math.min(3, s.fails) * 6000;
  if (preferred && preferred.length) {
    const idx = preferred.indexOf(e.path);
    if (idx >= 0) score -= 30000 - idx * 100;
  }
  return score;
}

export function prexzyEndpointCount() {
  return PREXZY_AI_ENDPOINTS.length;
}

export function prexzyBaseUrl() {
  return BASE;
}

/** Catalog + runtime state. kind/query/ready filters. */
export function listPrexzy({ kind = "", query = "", ready = false, limit = 30, chatOnly = false } = {}) {
  const k = String(kind || "").trim().toLowerCase();
  const q = String(query || "").trim().toLowerCase();
  const max = Math.max(1, Math.min(92, Math.round(Number(limit) || 30)));
  const now = Date.now();
  let list = PREXZY_AI_ENDPOINTS.slice();
  if (chatOnly) list = list.filter((e) => CHAT_KINDS.has(e.kind));
  if (k) list = list.filter((e) => e.kind === k);
  if (q) list = list.filter((e) => `${e.path} ${e.name} ${e.desc} ${e.kind}`.toLowerCase().includes(q));
  if (ready) list = list.filter((e) => entryScore(e) !== null);
  list.sort((a, b) => {
    const sa = entryScore(a);
    const sb = entryScore(b);
    if (sa === null && sb === null) return a.path.localeCompare(b.path);
    if (sa === null) return 1;
    if (sb === null) return -1;
    return sa - sb;
  });
  const items = list.slice(0, max).map((e) => {
    const s = rt(e.path);
    return {
      path: e.path,
      name: e.name,
      desc: e.desc,
      kind: e.kind,
      param: e.param,
      verified: e.verified ? { ok: e.verified.ok, ms: e.verified.ms } : null,
      runtime: {
        ok: s.ok,
        fails: s.fails,
        ewma_ms: s.ewmaMs ? Math.round(s.ewmaMs) : null,
        cooling_down_s: s.cooldownUntil > now ? Math.ceil((s.cooldownUntil - now) / 1000) : 0,
        last_error: s.lastError ? String(s.lastError).slice(0, 120) : null,
      },
    };
  });
  return { total: PREXZY_AI_ENDPOINTS.length, matched: list.length, returned: items.length, endpoints: items };
}

export function prexzyStatus() {
  const now = Date.now();
  const chat = PREXZY_AI_ENDPOINTS.filter((e) => CHAT_KINDS.has(e.kind));
  const chatReady = chat.filter((e) => entryScore(e) !== null && (e.verified ? e.verified.ok || rt(e.path).ok > 0 : true));
  const verifiedChat = chat.filter((e) => e.verified && e.verified.ok);
  let cooling = 0;
  for (const s of runtime.values()) if (s.cooldownUntil > now) cooling++;
  return {
    base: BASE,
    endpoints: PREXZY_AI_ENDPOINTS.length,
    chat_endpoints: chat.length,
    chat_verified: verifiedChat.length,
    chat_ready: chatReady.length,
    cooling_down: cooling,
    kinds: PREXZY_AI_ENDPOINTS.reduce((a, e) => { a[e.kind] = (a[e.kind] || 0) + 1; return a; }, {}),
  };
}

export function resolvePrexzyEndpoint(ref) {
  let s = String(ref || "").trim();
  if (!s) throw new Error("endpoint is empty");
  s = s.replace(/^https?:\/\/[^/]+/i, "").split("?")[0].replace(/\/+$/, "");
  const lower = s.toLowerCase();
  const norm = lower.startsWith("/") ? lower : lower.startsWith("ai/") ? "/" + lower : "/ai/" + lower;
  let hit = PREXZY_AI_ENDPOINTS.find((e) => e.path.toLowerCase() === norm);
  if (hit) return hit;
  hit = PREXZY_AI_ENDPOINTS.find((e) => e.name.toLowerCase() === lower);
  if (hit) return hit;
  const part = PREXZY_AI_ENDPOINTS.filter((e) => e.path.toLowerCase().includes(lower) || e.name.toLowerCase().includes(lower));
  if (part.length === 1) return part[0];
  if (part.length > 1) throw new Error(`"${ref}" matches several Prexzy endpoints: ${part.slice(0, 8).map((e) => e.path).join(", ")} — pass the full path`);
  throw new Error(`unknown Prexzy endpoint "${ref}" — call prexzy_models to list them`);
}

// Prexzy sits behind nginx with an 8 KB request-line limit, and its endpoints carry the prompt
// in the query string. Keep the URL-encoded query comfortably under that cap.
const MAX_QUERY_CHARS = 7400;
export const PREXZY_MAX_QUERY_CHARS = MAX_QUERY_CHARS;

function fitQueryValue(param, value) {
  const key = encodeURIComponent(param || "prompt");
  const text = String(value ?? "").toWellFormed();
  let qs = `${key}=${encodePrexzyQueryValue(text)}`;
  if (qs.length <= MAX_QUERY_CHARS) return { value: text, qs, truncated: false };
  // Binary-search the longest prefix that still encodes within the cap.
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const q = `${key}=${encodePrexzyQueryValue(text.slice(0, mid))}`;
    if (q.length <= MAX_QUERY_CHARS) lo = mid;
    else hi = mid - 1;
  }
  // Never split a surrogate pair at the boundary.
  if (lo > 0 && lo < text.length) {
    const code = text.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) lo--;
  }
  return { value: text.slice(0, lo), qs: `${key}=${encodePrexzyQueryValue(text.slice(0, lo))}`, truncated: true };
}

async function callEndpoint(entry, input, { timeoutMs, signal } = {}) {
  const started = Date.now();
  const param = entry.param || "prompt";
  const fitted = fitQueryValue(param, input);
  const url = `${BASE}${entry.path}?${fitted.qs}`;
  const st = rt(entry.path);
  const ms = Math.max(5000, Math.min(Number(timeoutMs) || 60000, 75000));
  let combined;
  try {
    combined = signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms);
  } catch {
    combined = AbortSignal.timeout(ms);
  }
  try {
    const res = await fetch(url, { headers: { "User-Agent": USER_AGENT, Accept: "application/json, text/plain, */*" }, signal: combined });
    const ct = res.headers.get("content-type") || "";
    const raw = await res.text();
    const elapsed = Date.now() - started;
    let j = null;
    try { j = JSON.parse(raw); } catch { /* not JSON */ }
    let error = null;
    let text = "";
    if (res.status !== 200) {
      error = (j && (j.error || j.message)) || `HTTP ${res.status}`;
    } else if (j && j.status === false) {
      error = j.error || j.message || "endpoint returned status false";
    } else if (j) {
      text = extractText(j);
      if (!text) error = "empty response";
    } else if (raw.trim() && !/^<!doctype|^<html/i.test(raw.trim())) {
      text = raw.trim().slice(0, 20000);
    } else {
      error = `non-JSON response (${ct || "unknown content-type"})`;
    }
    if (error) {
      st.fails++;
      st.lastError = String(error).slice(0, 200);
      st.lastAt = Date.now();
      st.cooldownUntil = Date.now() + COOLDOWN_MS * Math.min(4, Math.max(1, st.fails));
      return { ok: false, endpoint: entry.path, name: entry.name, ms: elapsed, status: res.status, error: String(error).slice(0, 300) };
    }
    st.ok++;
    st.fails = 0;
    st.cooldownUntil = 0;
    st.lastError = null;
    st.lastMs = elapsed;
    st.ewmaMs = st.ewmaMs ? Math.round(st.ewmaMs * 0.6 + elapsed * 0.4) : elapsed;
    st.lastAt = Date.now();
    return {
      ok: true,
      endpoint: entry.path,
      name: entry.name,
      model: j?.model || null,
      text: text.length > 20000 ? text.slice(0, 20000) : text,
      usage: j?.usage || null,
      truncated_input: fitted.truncated || undefined,
      ms: elapsed,
    };
  } catch (e) {
    const aborted = signal?.aborted || e?.name === "AbortError";
    // Caller aborts (client disconnect) are not the endpoint's fault.
    if (signal?.aborted) return { ok: false, endpoint: entry.path, name: entry.name, ms: Date.now() - started, status: 0, error: "aborted", aborted: true };
    const error = aborted ? `timeout after ${ms}ms` : String(e?.message || e).slice(0, 200);
    st.fails++;
    st.lastError = error;
    st.lastAt = Date.now();
    st.cooldownUntil = Date.now() + COOLDOWN_MS * Math.min(4, Math.max(1, st.fails));
    return { ok: false, endpoint: entry.path, name: entry.name, ms: Date.now() - started, status: 0, error };
  }
}

/**
 * Ask the Prexzy free AI pool. With no endpoint, ranks live chat endpoints (verified + low latency + no
 * cooldown) and fails over until one answers. Returns { ok, text, endpoint, model, ms, attempts, error? }.
 */
export async function prexzyChat({ prompt, system = "", endpoint = "", timeoutMs = 120000, attempts = 3, signal, exclude = [], preferred = null } = {}) {
  const p = String(prompt ?? "").trim();
  if (!p) throw new Error("prompt is required");
  const sys = String(system ?? "").trim();
  const input = sys ? `${sys}\n\n${p}` : p;
  const started = Date.now();
  const total = Math.max(8000, Math.min(Number(timeoutMs) || 120000, 300000));
  const deadline = started + total;
  const tried = [];

  if (endpoint) {
    const entry = resolvePrexzyEndpoint(endpoint);
    const r = await callEndpoint(entry, input, { timeoutMs: total, signal });
    return { ...r, attempts: [{ endpoint: entry.path, ok: r.ok, ms: r.ms, error: r.error || null }] };
  }

  const ranked = PREXZY_AI_ENDPOINTS
    .filter((e) => CHAT_KINDS.has(e.kind))
    .map((e) => ({ e, s: entryScore(e, preferred) }))
    .filter((x) => x.s !== null && !exclude.includes(x.e.path))
    .sort((a, b) => a.s - b.s)
    .map((x) => x.e);

  const maxAttempts = Math.max(1, Math.min(6, Math.round(Number(attempts) || 3)));
  for (const entry of ranked.slice(0, maxAttempts)) {
    const remaining = deadline - Date.now();
    if (remaining < 5000) break;
    if (signal?.aborted) return { ok: false, aborted: true, error: "aborted", attempts: tried, ms: Date.now() - started };
    const perCall = Math.min(remaining, Math.max(15000, Math.min(60000, total)));
    const r = await callEndpoint(entry, input, { timeoutMs: perCall, signal });
    tried.push({ endpoint: entry.path, ok: r.ok, ms: r.ms, error: r.error || null });
    if (r.ok) return { ...r, attempts: tried };
    if (r.aborted) return { ok: false, aborted: true, error: "aborted", attempts: tried, ms: Date.now() - started };
    if (Date.now() >= deadline) break;
  }
  const lastErr = tried.length ? tried[tried.length - 1].error : "no chat endpoint available (all cooling down)";
  return {
    ok: false,
    error: `Prexzy pool failed: ${lastErr}`,
    attempts: tried,
    ms: Date.now() - started,
  };
}

export { PREXZY_AI_ENDPOINTS };
export { sleep as _sleep };
