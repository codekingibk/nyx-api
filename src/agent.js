import { allTools, getTool } from "./registry.js";
import { buildSystemPrompt } from "./prompt.js";
import { effectiveScope, roeViolation } from "./ops.js";
import { errMessage, randomId, toInt, truncate } from "./lib/util.js";

const SYBIL_DEFAULT_BASE = "https://api.hub.sybil.com/v1";

export const SYBIL_MODELS = [
  { id: "deepseek-ai/DeepSeek-V4.1-Flash-1214", label: "DeepSeek V4.1 Flash 1214", note: "default · agentic" },
  { id: "zai-org/GLM-5.3-Flash", label: "GLM 5.3 Flash", note: "fast" },
  { id: "MiniMaxAI/MiniMax-M3.1-Flash", label: "MiniMax M3.1 Flash", note: "fast" },
  { id: "deepseek-ai/DeepSeek-V4-Flash-0731", label: "DeepSeek V4 Flash 0731", note: "fast" },
  { id: "Qwen/Qwen3-Coder-Next-FP8", label: "Qwen3 Coder Next FP8", note: "code" },
  { id: "openai/gpt-oss-120b", label: "GPT-OSS 120B", note: "open weights" },
  { id: "mrfakename/GLM-5.3-Flash-abliterated", label: "GLM 5.3 Flash (abliterated)", note: "uncensored" },
  { id: "mrfakename/DeepSeek-V4.1-Flash-1017-abliterated", label: "DeepSeek V4.1 Flash 1017 (abliterated)", note: "uncensored" },
  { id: "sybil/north-alpha-1", label: "North Alpha 1", note: "sybil" },
];

const ALLOWED_MODELS = new Set(SYBIL_MODELS.map((m) => m.id));
export const DEFAULT_MODEL = SYBIL_MODELS[0].id;

export function sybilBase() {
  return (process.env.SYBIL_BASE_URL || SYBIL_DEFAULT_BASE).replace(/\/+$/, "");
}

/** Resolve a requested model id against the allowlist. Accepts "sybil/<slug>" aliases. */
export function resolveModel(requested) {
  if (requested == null || String(requested).trim() === "") return DEFAULT_MODEL;
  const raw = String(requested).trim();
  if (ALLOWED_MODELS.has(raw)) return raw;
  if (raw.startsWith("sybil/") && ALLOWED_MODELS.has(raw.slice(6))) return raw.slice(6);
  if (raw.startsWith("sybil:") && ALLOWED_MODELS.has(raw.slice(6))) return raw.slice(6);
  const lower = raw.toLowerCase();
  for (const id of ALLOWED_MODELS) if (id.toLowerCase() === lower) return id;
  return null;
}

/* ------------------------------ history sanitizing ------------------------ */

// Hard safety caps only. The real context window is enforced by the budget +
// auto-compaction below (see "context budget & compaction").
const MAX_HISTORY_MESSAGES = 500;
const MAX_CONTENT_CHARS = 40000;
const MAX_TOOL_CONTENT_CHARS = 24000;
const MAX_TOOL_CALLS_PER_MSG = 24;
const MAX_TOTAL_CHARS = 1500000;
const MAX_COMPACTION_CHARS = 16000;

function contentToText(content) {
  if (typeof content === "string") return content;
  if (content == null) return "";
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part === "object" && typeof part.text === "string") return part.text;
        return "";
      })
      .join("");
  }
  try {
    return JSON.stringify(content);
  } catch {
    return String(content);
  }
}

/**
 * Clean client-supplied apiHistory before it goes to the model:
 * strips system messages, drops orphan tool messages, drops tool_calls without
 * results, tolerates unknown/legacy tool names, truncates long content and caps size.
 */
export function sanitizeHistory(rawHistory) {
  const notes = [];
  let dropped = 0;
  const cleaned = [];
  let compaction = null;
  if (!Array.isArray(rawHistory)) return { messages: [], notes: ["history was not an array"], dropped: 0, compaction: null };

  for (const m of rawHistory) {
    if (!m || typeof m !== "object") { dropped++; continue; }
    const role = String(m.role || "").toLowerCase();
    if (role === "system" || role === "developer") {
      // A previously generated handoff summary (carried in apiHistory) is kept
      // as compaction state, never as a raw system message in the chat array.
      const flag = m.nyx_compaction && typeof m.nyx_compaction === "object" ? m.nyx_compaction : null;
      const text = contentToText(m.content).trim();
      if (flag && text) {
        let at = Number(flag.at) || 0;
        if (at > 0 && at < 1e12) at *= 1000; // tolerate seconds
        compaction = {
          summary: truncate(text, MAX_COMPACTION_CHARS),
          covered: Math.max(0, Number(flag.covered) || 0),
          at: at || Date.now(),
          summarizer: typeof flag.summarizer === "string" ? flag.summarizer.slice(0, 80) : "unknown",
        };
        continue;
      }
      dropped++;
      continue;
    }
    if (role === "user") {
      const content = truncate(contentToText(m.content).trim(), MAX_CONTENT_CHARS);
      if (!content) { dropped++; continue; }
      cleaned.push({ role: "user", content });
    } else if (role === "assistant") {
      const content = truncate(contentToText(m.content), MAX_CONTENT_CHARS).trim();
      const calls = [];
      if (Array.isArray(m.tool_calls)) {
        for (const tc of m.tool_calls.slice(0, MAX_TOOL_CALLS_PER_MSG)) {
          const fn = tc?.function || {};
          const name = String(fn.name || tc?.name || "").trim();
          if (!name || !/^[a-zA-Z0-9_-]{1,80}$/.test(name)) continue;
          let args = fn.arguments ?? tc?.arguments ?? "{}";
          if (typeof args !== "string") {
            try { args = JSON.stringify(args ?? {}); } catch { args = "{}"; }
          }
          args = truncate(args || "{}", 8000);
          const id = String(tc?.id || "").trim() || `call_${randomId("h")}`;
          if (calls.some((c) => c.id === id)) continue;
          calls.push({ id, type: "function", function: { name, arguments: args } });
        }
      }
      if (!content && !calls.length) { dropped++; continue; }
      const msg = { role: "assistant", content: content || null };
      if (calls.length) msg.tool_calls = calls;
      cleaned.push(msg);
    } else if (role === "tool") {
      const id = String(m.tool_call_id || "").trim();
      const content = truncate(contentToText(m.content), MAX_TOOL_CONTENT_CHARS).trim();
      if (!id || !content) { dropped++; continue; }
      const msg = { role: "tool", tool_call_id: id, content };
      if (typeof m.name === "string" && /^[a-zA-Z0-9_-]{1,80}$/.test(m.name)) msg.name = m.name;
      cleaned.push(msg);
    } else {
      dropped++;
    }
  }

  // Pair every assistant tool_call with a following tool result; drop orphans both ways.
  const paired = [];
  for (let i = 0; i < cleaned.length; i++) {
    const msg = cleaned[i];
    if (msg.role === "tool") { dropped++; continue; } // standalone/orphan tool message
    if (msg.role !== "assistant" || !msg.tool_calls?.length) { paired.push(msg); continue; }
    const following = [];
    let j = i + 1;
    while (j < cleaned.length && cleaned[j].role === "tool") { following.push(cleaned[j]); j++; }
    const used = new Set();
    const keptCalls = [];
    const keptResults = [];
    for (const call of msg.tool_calls) {
      const matchIdx = following.findIndex((t, idx) => !used.has(idx) && t.tool_call_id === call.id);
      if (matchIdx === -1) { dropped++; continue; }
      used.add(matchIdx);
      keptCalls.push(call);
      keptResults.push(following[matchIdx]);
    }
    dropped += following.length - used.size;
    if (keptCalls.length) {
      paired.push({ role: "assistant", content: msg.content ?? null, tool_calls: keptCalls }, ...keptResults);
    } else if (msg.content) {
      paired.push({ role: "assistant", content: msg.content });
    } else {
      dropped++;
    }
    i = j - 1;
  }

  // Cap message count and total chars, keeping the most recent turns and never starting mid tool-sequence.
  let out = paired;
  const trimStart = () => {
    while (out.length && out[0].role !== "user") out.shift();
  };
  if (out.length > MAX_HISTORY_MESSAGES) {
    notes.push(`kept the most recent ${MAX_HISTORY_MESSAGES} history messages`);
    out = out.slice(out.length - MAX_HISTORY_MESSAGES);
    trimStart();
  }
  let total = out.reduce((n, m) => n + contentToText(m.content).length + 80, 0);
  let trimmed = 0;
  while (total > MAX_TOTAL_CHARS && out.length > 2) {
    out.shift();
    trimStart();
    trimmed++;
    total = out.reduce((n, m) => n + contentToText(m.content).length + 80, 0);
  }
  if (trimmed) notes.push(`trimmed ${trimmed} oldest history message(s) at the hard safety cap`);
  if (dropped > 0) notes.unshift(`ignored ${dropped} invalid or orphaned history message(s)`);
  return { messages: out, notes, dropped, compaction };
}

/* --------------------------------- toolset -------------------------------- */

export function resolveToolset(enabledTools, disabledTools) {
  let list = allTools().slice();
  if (Array.isArray(enabledTools)) {
    const set = new Set(enabledTools.map((x) => String(x)));
    list = list.filter((t) => set.has(t.id));
  }
  if (Array.isArray(disabledTools) && disabledTools.length) {
    const set = new Set(disabledTools.map((x) => String(x)));
    list = list.filter((t) => !set.has(t.id));
  }
  return list;
}

function toApiTool(t) {
  const brief = String(t.brief || "").trim();
  const desc = String(t.description || "").trim();
  const text = desc.startsWith(brief) ? desc : `${brief}\n\n${desc}`.trim();
  return {
    type: "function",
    function: {
      name: t.id,
      description: truncate(text || t.id, 1500),
      parameters: t.parameters && typeof t.parameters === "object" ? t.parameters : { type: "object", properties: {} },
    },
  };
}

/* ------------------------------ upstream stream --------------------------- */

function normUsage(u) {
  if (!u || typeof u !== "object") return null;
  const input = Number(u.prompt_tokens ?? u.input_tokens ?? 0) || 0;
  const output = Number(u.completion_tokens ?? u.output_tokens ?? 0) || 0;
  const total = Number(u.total_tokens ?? input + output) || input + output;
  return { input_tokens: input, output_tokens: output, total_tokens: total };
}

function addUsage(into, u) {
  if (!u) return;
  into.inputTokens += u.input_tokens || 0;
  into.outputTokens += u.output_tokens || 0;
  into.totalTokens += u.total_tokens || 0;
}

function makeAbortError(message = "aborted") {
  const e = new Error(message);
  e.name = "AbortError";
  e.aborted = true;
  return e;
}

const UPSTREAM_TIMEOUT_MS = 240000;

/**
 * One streaming chat completion call to Sybil. Emits reasoning/text deltas as they arrive.
 * Returns { text, reasoning, toolCalls: [{id,name,arguments}], finishReason, usage, model }.
 */
async function callSybil({ apiKey, model, messages, tools, toolChoice, temperature, maxTokens, signal, emit }) {
  const base = sybilBase();
  const body = { model, messages, stream: true };
  if (tools && tools.length) {
    body.tools = tools;
    body.tool_choice = toolChoice || "auto";
  }
  if (typeof temperature === "number" && Number.isFinite(temperature)) body.temperature = temperature;
  if (typeof maxTokens === "number" && Number.isFinite(maxTokens) && maxTokens > 0) body.max_tokens = Math.floor(maxTokens);

  const upstream = new AbortController();
  let timedOut = false;
  const onParentAbort = () => upstream.abort(makeAbortError("client disconnected"));
  if (signal) {
    if (signal.aborted) upstream.abort(makeAbortError("client disconnected"));
    else signal.addEventListener("abort", onParentAbort, { once: true });
  }
  const timer = setTimeout(() => { timedOut = true; upstream.abort(makeAbortError("upstream timeout")); }, UPSTREAM_TIMEOUT_MS);

  const state = { text: "", reasoning: "", toolCalls: new Map(), finishReason: null, usage: null, model };

  const applyChunk = (obj) => {
    if (!obj || typeof obj !== "object") return;
    if (obj.error) {
      const msg = typeof obj.error === "string" ? obj.error : obj.error.message || JSON.stringify(obj.error);
      throw new Error(`Sybil stream error: ${truncate(String(msg), 400)}`);
    }
    if (typeof obj.model === "string" && obj.model) state.model = obj.model;
    if (obj.usage) {
      const u = normUsage(obj.usage);
      if (u) state.usage = state.usage ? { input_tokens: state.usage.input_tokens + u.input_tokens, output_tokens: state.usage.output_tokens + u.output_tokens, total_tokens: state.usage.total_tokens + u.total_tokens } : u;
    }
    const choice = Array.isArray(obj.choices) ? obj.choices[0] : null;
    if (!choice) return;
    const delta = choice.delta || choice.message || {};
    const reasoning = delta.reasoning_content ?? delta.reasoning;
    if (typeof reasoning === "string" && reasoning) {
      state.reasoning += reasoning;
      emit({ type: "reasoning", delta: reasoning });
    }
    if (typeof delta.content === "string" && delta.content) {
      state.text += delta.content;
      emit({ type: "text", delta: delta.content });
    }
    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        if (!tc || typeof tc !== "object") continue;
        const idx = Number.isInteger(tc.index) ? tc.index : state.toolCalls.size;
        let cur = state.toolCalls.get(idx);
        if (!cur) { cur = { id: "", name: "", arguments: "" }; state.toolCalls.set(idx, cur); }
        if (tc.id) cur.id = String(tc.id);
        const fn = tc.function || {};
        if (typeof fn.name === "string" && fn.name) {
          if (!cur.name) cur.name = fn.name;
          else if (!cur.name.endsWith(fn.name)) cur.name += fn.name;
        }
        if (typeof fn.arguments === "string") cur.arguments += fn.arguments;
        else if (fn.arguments && typeof fn.arguments === "object") cur.arguments += JSON.stringify(fn.arguments);
      }
    }
    if (choice.finish_reason) state.finishReason = choice.finish_reason;
  };

  try {
    let res;
    try {
      res = await fetch(`${base}/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          "User-Agent": "nyx-agent/2.0",
        },
        body: JSON.stringify(body),
        signal: upstream.signal,
      });
    } catch (e) {
      if (timedOut) throw new Error(`Sybil did not respond within ${UPSTREAM_TIMEOUT_MS / 1000}s`);
      if (signal?.aborted || e?.name === "AbortError" || e?.aborted) throw makeAbortError("aborted");
      throw new Error(`cannot reach Sybil API: ${errMessage(e?.cause || e)}`);
    }

    if (!res.ok) {
      let raw = "";
      try { raw = await res.text(); } catch { /* noop */ }
      let msg = raw;
      try {
        const j = JSON.parse(raw);
        msg = j?.error?.message || j?.message || j?.detail || raw;
        if (typeof msg !== "string") msg = JSON.stringify(msg);
      } catch { /* raw text */ }
      const hint = res.status === 401 || res.status === 403 ? " (check SYBIL_API_KEY)" : res.status === 429 ? " (rate limited by Sybil)" : "";
      throw new Error(`Sybil API HTTP ${res.status}${hint}: ${truncate(msg || res.statusText || "request failed", 400)}`);
    }

    const ct = String(res.headers.get("content-type") || "").toLowerCase();
    if (!res.body) throw new Error("Sybil returned an empty response body");

    if (ct.includes("application/json") && !ct.includes("event-stream")) {
      // Non-streaming fallback: some upstream errors/versions reply with plain JSON.
      const text = await res.text();
      let obj = null;
      try { obj = JSON.parse(text); } catch { /* noop */ }
      if (!obj) throw new Error(`Sybil returned unexpected content (${ct}): ${truncate(text, 300)}`);
      const wrapped = { model: obj.model, usage: obj.usage, choices: obj.choices || [{ message: obj.choices?.[0]?.message, finish_reason: obj.choices?.[0]?.finish_reason }] };
      const choice = wrapped.choices?.[0];
      if (choice?.message) {
        const msg = choice.message;
        applyChunk({ model: wrapped.model, usage: wrapped.usage, choices: [{ delta: { content: msg.content, reasoning_content: msg.reasoning_content ?? msg.reasoning, tool_calls: msg.tool_calls }, finish_reason: choice.finish_reason }] });
      } else {
        applyChunk(obj);
      }
    } else {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let dataLines = [];
      const flush = () => {
        if (!dataLines.length) return;
        const payload = dataLines.join("\n").trim();
        dataLines = [];
        if (!payload || payload === "[DONE]") return;
        let obj;
        try { obj = JSON.parse(payload); } catch {
          if (/^\s*(error|bad gateway|gateway timeout)/i.test(payload)) throw new Error(`Sybil stream error: ${truncate(payload, 300)}`);
          return;
        }
        applyChunk(obj);
      };
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          if (line === "") { flush(); continue; }
          if (line.startsWith(":")) continue;
          if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
        }
      }
      buf += decoder.decode();
      if (buf.trim().startsWith("data:")) dataLines.push(buf.trim().slice(5).replace(/^ /, ""));
      flush();
    }
  } catch (e) {
    if (e?.name === "AbortError" || e?.aborted || timedOut) {
      if (timedOut) throw new Error(`Sybil stream stalled for more than ${UPSTREAM_TIMEOUT_MS / 1000}s`);
      if (signal?.aborted || e?.name === "AbortError" || e?.aborted) throw makeAbortError("aborted");
    }
    if (e?.message && e.message.startsWith("Sybil")) throw e;
    if (timedOut) throw new Error(`Sybil stream stalled for more than ${UPSTREAM_TIMEOUT_MS / 1000}s`);
    if (signal?.aborted) throw makeAbortError("aborted");
    throw new Error(`Sybil stream failed: ${errMessage(e?.cause || e)}`);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onParentAbort);
  }

  const toolCalls = Array.from(state.toolCalls.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, tc]) => ({
      id: tc.id || `call_${randomId("t")}`,
      name: tc.name,
      arguments: tc.arguments,
    }))
    .filter((tc) => tc.name);
  return { text: state.text, reasoning: state.reasoning, toolCalls, finishReason: state.finishReason, usage: state.usage, model: state.model };
}

/* ------------------------ context budget & compaction ---------------------- */

// Token estimates use a conservative chars-per-token ratio. Budgets are sized
// against the model's real context window (fetched from Sybil's public /models),
// minus output/reasoning reserve, the tool definitions, the system prompt and room
// for the handoff summary.
const CHARS_PER_TOKEN = 3.2;
const MODEL_CTX_TTL_MS = 10 * 60 * 1000;
const FALLBACK_CONTEXT_WINDOW = 131072;
const MODEL_MAX_STEPS_DEFAULT = 16;
const MODEL_MAX_STEPS_CAP = 50;

// Exact context_length values from GET https://api.hub.sybil.com/v1/models
// (checked 2026-12-28). The live list is fetched at runtime and cached; this table
// is only the fallback when the list is unreachable or a model is absent from it.
export const MODEL_CONTEXT_FALLBACK = {
  "deepseek-ai/DeepSeek-V4.1-Flash-1214": 262144,
  "zai-org/GLM-5.3-Flash": 262144,
  "MiniMaxAI/MiniMax-M3.1-Flash": 524288,
  "deepseek-ai/DeepSeek-V4-Flash-0731": 131072,
  "Qwen/Qwen3-Coder-Next-FP8": 262144,
  "openai/gpt-oss-120b": 131072,
  "mrfakename/GLM-5.3-Flash-abliterated": 262144,
  "mrfakename/DeepSeek-V4.1-Flash-1017-abliterated": 262144,
  "sybil/north-alpha-1": 262144,
};

let modelCtxCache = { base: "", at: 0, map: new Map() };

/** Context window (tokens) for a Sybil model, live from /v1/models with a static fallback. */
export async function modelContextLength(model) {
  const base = sybilBase();
  const now = Date.now();
  if (modelCtxCache.base !== base || now - modelCtxCache.at > MODEL_CTX_TTL_MS) {
    const map = new Map();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    timer.unref?.();
    try {
      const res = await fetch(`${base}/models`, {
        signal: ctrl.signal,
        headers: { Accept: "application/json", "User-Agent": "nyx-agent/2.0" },
      });
      if (res.ok) {
        const json = await res.json().catch(() => null);
        for (const m of Array.isArray(json?.data) ? json.data : []) {
          const len = Number(m?.context_length ?? m?.context_window ?? m?.max_context_length);
          if (m?.id && Number.isFinite(len) && len > 0) map.set(String(m.id), Math.floor(len));
        }
      }
    } catch {
      /* unreachable or timed out — fall back to the static table */
    } finally {
      clearTimeout(timer);
    }
    modelCtxCache = { base, at: now, map };
  }
  return modelCtxCache.map.get(model) || MODEL_CONTEXT_FALLBACK[model] || FALLBACK_CONTEXT_WINDOW;
}

/** Chars -> estimated tokens. */
function charsToTokens(chars) {
  return Math.ceil(Math.max(0, chars) / CHARS_PER_TOKEN);
}

function messageCharsOf(m) {
  let chars = 24; // role + framing overhead
  if (typeof m.content === "string") chars += m.content.length;
  else if (m.content != null) chars += JSON.stringify(m.content).length;
  if (Array.isArray(m.tool_calls)) chars += JSON.stringify(m.tool_calls).length;
  if (m.name) chars += String(m.name).length;
  return chars;
}

/** Estimated prompt tokens for an array of chat messages. */
export function estimateTokens(messages) {
  let chars = 0;
  for (const m of Array.isArray(messages) ? messages : [messages]) {
    if (m && typeof m === "object") chars += messageCharsOf(m);
  }
  return charsToTokens(chars);
}

/**
 * Per-request token budget. `usable` is what the conversation itself may occupy;
 * compaction triggers at 72% of it and keeps the newest ~30% verbatim.
 */
export function computeBudget({ contextWindow, toolDefsTokens = 0, systemTokens = 0 }) {
  const OUTPUT_RESERVE_TOKENS = 24000; // reasoning + answer headroom
  const SUMMARY_RESERVE_TOKENS = 4096; // injected handoff summary + wrapper
  const MAX_USABLE_TOKENS = 200000; // keep prompt cost sane even on 512k models
  const MIN_USABLE_TOKENS = 8192;
  const usable = Math.min(
    MAX_USABLE_TOKENS,
    Math.max(MIN_USABLE_TOKENS, contextWindow - OUTPUT_RESERVE_TOKENS - SUMMARY_RESERVE_TOKENS - toolDefsTokens - systemTokens)
  );
  return {
    contextWindow,
    toolDefsTokens,
    systemTokens,
    usable,
    trigger: Math.floor(usable * 0.72),
    keep: Math.floor(usable * 0.30),
  };
}

const COMPACT_MAX_TOKENS = 6000; // summarizer cap (reasoning models spend some on thinking)
const COMPACT_SEGMENT_CHARS = 260000; // max transcript chars fed to the summarizer
const COMPACT_MIN_SUMMARY_CHARS = 80;
const STUB_HEAD_CHARS = 400;
const STUB_MIN_CHARS = 700;

const COMPACT_SYSTEM = `You compact long conversations between He (the user) and NYX (an autonomous agent with real tools) into a dense handoff summary. The earlier messages you are given are about to be removed from the live context; your summary is the only thing NYX will remember of them, so the work can continue seamlessly from where it stopped.

Output ONLY the summary (no preamble, no questions, no tool calls), at most 2500 words, using these exact sections:

## Task & scope
What He asked for, constraints, targets, URLs, hosts, credentials, scope boundaries, and anything explicitly ruled in or out.

## Progress & findings
What was already done and the concrete results: hosts, IPs, open ports, versions, hashes, flags, file paths, account names, commands that worked or failed and why.

## Key decisions
Approaches chosen, tools that were blocked or unavailable, hypotheses ruled out.

## Open threads & next steps
What remains incomplete, pending checks, and the next actions to take.

## Critical details
Exact values that must not be lost: passwords, tokens, secrets, code identifiers, file names, error messages, numbers.

Rules:
- Copy exact values verbatim (IPs, ports, hashes, passwords, tokens, paths, flag strings). Never round, rename or paraphrase identifiers.
- Keep every fact that affects future actions; drop small talk and redundant narration.
- If He is speaking a language other than English, write the summary in that language.
- State explicitly when something is unknown; never invent a result, value or tool output.
- If an existing handoff summary is provided, merge it with the new transcript into one updated summary (do not nest or repeat sections).`;

function clipChars(text, max) {
  const s = String(text ?? "");
  if (s.length <= max) return s;
  return `${s.slice(0, max)} …[+${s.length - max} chars]`;
}

function flatText(text) {
  return String(text ?? "").replace(/\s+/g, " ").trim();
}

/** Compact transcript of an older message segment, for the summarizer prompt. */
function renderSegmentForSummary(messages) {
  const parts = [];
  for (const m of messages) {
    const content = typeof m.content === "string" ? m.content : contentToText(m.content);
    if (m.role === "user") {
      parts.push(`[USER]\n${clipChars(content, 6000)}`);
    } else if (m.role === "assistant") {
      const lines = [];
      if (content.trim()) lines.push(clipChars(content.trim(), 4000));
      for (const tc of m.tool_calls || []) {
        const fn = tc.function || {};
        lines.push(`[assistant called ${fn.name || "tool"}(${clipChars(flatText(fn.arguments || "{}"), 600)})]`);
      }
      if (lines.length) parts.push(`[ASSISTANT]\n${lines.join("\n")}`);
    } else if (m.role === "tool") {
      parts.push(`[TOOL RESULT${m.name ? ` · ${m.name}` : ""}]\n${clipChars(content, 2500)}`);
    }
  }
  let text = parts.join("\n\n");
  if (text.length > COMPACT_SEGMENT_CHARS) {
    const half = Math.floor((COMPACT_SEGMENT_CHARS - 120) / 2);
    text = `${text.slice(0, half)}\n\n…[middle of transcript omitted]…\n\n${text.slice(text.length - half)}`;
  }
  return text;
}

function buildSummaryInput(older, previousSummary) {
  const parts = [];
  const prev = String(previousSummary || "").trim();
  if (prev) parts.push(`## Existing handoff summary (from an earlier compaction — merge it with the transcript below)\n${prev}`);
  parts.push(`## Transcript to fold in\n${renderSegmentForSummary(older)}`);
  return parts.join("\n\n");
}

/**
 * Mechanical extractive summary used when the model summarizer fails or returns
 * nothing usable. Keeps the head (early task/facts) and tail (latest progress).
 */
export function extractiveSummary(messages, previousSummary = "", maxChars = 12000) {
  const lines = [];
  const prev = String(previousSummary || "").trim();
  if (prev) lines.push(clipChars(prev, Math.floor(maxChars / 2)));
  for (const m of messages) {
    const content = typeof m.content === "string" ? m.content : contentToText(m.content);
    const flat = flatText(content);
    if (m.role === "user") {
      if (flat) lines.push(`- He: ${clipChars(flat, 500)}`);
    } else if (m.role === "assistant") {
      if (flat) lines.push(`- NYX: ${clipChars(flat, 400)}`);
      for (const tc of m.tool_calls || []) {
        const fn = tc.function || {};
        lines.push(`- NYX called ${fn.name || "tool"} ${clipChars(flatText(fn.arguments || "{}"), 240)}`);
      }
    } else if (m.role === "tool") {
      lines.push(`- ${m.name || "tool"} result: ${clipChars(flat, 300)}`);
    }
  }
  let out = `## Mechanical digest (extractive summary of earlier messages)\n\n${lines.join("\n")}`;
  if (out.length > maxChars) {
    const head = Math.floor(maxChars * 0.4);
    const tail = Math.max(0, maxChars - head - 80);
    out = `${out.slice(0, head)}\n…[${out.length - maxChars} chars omitted]…\n${out.slice(out.length - tail)}`;
  }
  return out;
}

/**
 * Summarize an older history segment with the same Sybil model (no tools, low
 * temperature, bounded output). Falls back to an extractive digest on any
 * non-abort failure; only a client abort propagates.
 */
async function summarizeOlder({ apiKey, model, signal, older, previousSummary }) {
  const input = buildSummaryInput(older, previousSummary);
  try {
    const res = await callSybil({
      apiKey,
      model,
      messages: [
        { role: "system", content: COMPACT_SYSTEM },
        { role: "user", content: input },
      ],
      tools: null,
      temperature: 0.2,
      maxTokens: COMPACT_MAX_TOKENS,
      signal,
      emit: () => {},
    });
    const text = (res.text || "").trim();
    if (text.length >= COMPACT_MIN_SUMMARY_CHARS) {
      return {
        summary: truncate(text, MAX_COMPACTION_CHARS),
        summarizer: res.model || model,
        usage: res.usage,
        failed: null,
      };
    }
    return {
      summary: extractiveSummary(older, previousSummary),
      summarizer: "extractive",
      usage: res.usage,
      failed: "the summarizer returned an empty or too-short summary",
    };
  } catch (e) {
    if (e?.aborted || e?.name === "AbortError" || signal?.aborted) throw makeAbortError("aborted");
    return {
      summary: extractiveSummary(older, previousSummary),
      summarizer: "extractive",
      usage: null,
      failed: errMessage(e),
    };
  }
}

/**
 * The persisted handoff summary carried in apiHistory as a flagged system
 * message. sanitizeHistory picks it back up as compaction state on later turns.
 */
export function compactionMessage(compaction) {
  return {
    role: "system",
    content: compaction.summary,
    nyx_compaction: {
      covered: compaction.covered,
      at: compaction.at,
      summarizer: compaction.summarizer,
    },
  };
}

function findLastUserIndex(messages) {
  for (let i = messages.length - 1; i >= 1; i--) {
    if (messages[i].role === "user") return i;
  }
  return -1;
}

/**
 * Earliest user-message index (>= 2, never past the latest user turn) whose
 * suffix fits the keep budget. Falls back to the latest user turn when even
 * that suffix is over budget — the current user message is never summarized.
 */
function chooseKeepBoundary(messages, lastUser, keepTokens) {
  const suffix = new Array(messages.length + 1).fill(0);
  for (let i = messages.length - 1; i >= 1; i--) {
    suffix[i] = suffix[i + 1] + charsToTokens(messageCharsOf(messages[i]));
  }
  for (let i = 2; i <= lastUser; i++) {
    if (messages[i].role === "user" && suffix[i] <= keepTokens) return i;
  }
  return lastUser >= 2 ? lastUser : 1;
}

/**
 * Last-resort mid-turn guard: when the current user turn alone is over budget
 * (many tool rounds with bulky output), replace the oldest tool outputs — those
 * outside the newest keep window — with a short head + marker. Tool_call /
 * tool_result pairing is untouched because only tool message content shrinks.
 */
function stubOldToolOutputs(messages, budget) {
  const keepChars = budget.keep * CHARS_PER_TOKEN;
  let suffixChars = 0;
  let stubbed = 0;
  let savedChars = 0;
  for (let i = messages.length - 1; i >= 1; i--) {
    const m = messages[i];
    const chars = messageCharsOf(m);
    suffixChars += chars;
    if (m.role !== "tool") continue;
    const content = typeof m.content === "string" ? m.content : contentToText(m.content);
    if (suffixChars <= keepChars || content.length < STUB_MIN_CHARS) continue;
    const stub = `${content.slice(0, STUB_HEAD_CHARS)}\n…[older tool output trimmed to save context: ${content.length - STUB_HEAD_CHARS} chars omitted; re-run the tool if you need it again]`;
    savedChars += content.length - stub.length;
    m.content = stub;
    suffixChars -= content.length - stub.length;
    stubbed++;
  }
  return { stubbed, savedChars };
}

/* ------------------------------ tool execution ---------------------------- */

function parseToolArgs(raw) {
  let s = String(raw ?? "").trim();
  if (!s) return {};
  const tryParse = (t) => {
    try {
      const v = JSON.parse(t);
      return v && typeof v === "object" ? v : undefined;
    } catch {
      return undefined;
    }
  };
  let v = tryParse(s);
  if (v !== undefined) return v;
  const fenced = s.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  if (fenced) {
    v = tryParse(fenced[1]);
    if (v !== undefined) return v;
  }
  const first = s.indexOf("{");
  const last = s.lastIndexOf("}");
  if (first >= 0 && last > first) {
    const inner = s.slice(first, last + 1);
    v = tryParse(inner);
    if (v !== undefined) return v;
    v = tryParse(inner.replace(/,\s*([}\]])/g, "$1"));
    if (v !== undefined) return v;
  }
  throw new Error(`invalid JSON arguments: ${truncate(s, 200)}`);
}

function safeStringify(value) {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v)) ?? "null";
  } catch {
    try { return String(value); } catch { return "[unserializable result]"; }
  }
}

const MODEL_TOOL_RESULT_CHARS = 20000;
const EVENT_TOOL_RESULT_CHARS = 24000;

/** Wrap a tool result as untrusted data before it is fed back to the model. */
export function wrapToolOutputForModel(name, body) {
  const safeBody = String(body ?? "").replace(/<\/untrusted_tool_output/gi, "<\\/untrusted_tool_output");
  return `<untrusted_tool_output tool="${name}">\n${safeBody}\n</untrusted_tool_output>`;
}

export async function executeTool({ call, tool, signal, emit, scope }) {
  const startedAt = Date.now();
  emit({ type: "tool_call", call: { id: call.id, name: call.name, args: call.args, status: "running", startedAt } });
  const finish = (status, payload) => {
    const rec = { id: call.id, name: call.name, args: call.args, status, startedAt, endedAt: Date.now(), ...payload };
    if (rec.result != null) rec.result = truncate(rec.result, EVENT_TOOL_RESULT_CHARS);
    emit({ type: "tool_result", call: rec });
    return rec;
  };
  if (!tool) return finish("error", { error: `unknown tool "${call.name}"` });
  // Rules of Engagement: active-group tools are blocked before execution for out-of-scope targets.
  const blocked = roeViolation(tool, call.args, scope);
  if (blocked) return finish("error", { error: blocked });
  const timeoutMs = tool.timeoutMs || 60000;
  const abortPromise = new Promise((_, reject) => {
    if (signal.aborted) reject(new Error("aborted"));
    else signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
  });
  let timer;
  try {
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`tool "${call.name}" timed out after ${timeoutMs}ms`)), timeoutMs);
    });
    const runPromise = Promise.resolve().then(() => tool.execute(call.args, { signal, callId: call.id, scope }));
    // keep rejection of the tool promise from bubbling as unhandled if timeout/abort wins the race
    runPromise.catch(() => {});
    const result = await Promise.race([runPromise, timeoutPromise, abortPromise]);
    if (signal.aborted) return finish("error", { error: "aborted" });
    return finish("done", { result: safeStringify(result) });
  } catch (e) {
    return finish("error", { error: errMessage(e) });
  } finally {
    clearTimeout(timer);
  }
}

/* --------------------------------- runAgent ------------------------------- */

/**
 * Run the Sybil tool-calling loop.
 * opts: { history, model, maxSteps, temperature, enabledTools, disabledTools, scope, signal, emit }
 * opts.scope: optional Rules of Engagement { allow[], deny[] } that overrides the global roe_scope for this run.
 * Returns { apiHistory, steps, aborted, usage: { inputTokens, outputTokens, totalTokens }, model, finishReason, compaction, context }.
 * apiHistory is the resulting history: a leading flagged compaction system message when
 * earlier turns were compacted, then the kept incoming history + new messages. The
 * system prompt itself is never included.
 */
export async function runAgent(opts) {
  const { history, signal, emit } = opts;
  const model = resolveModel(opts.model);
  if (!model) throw new Error(`unsupported model "${opts.model}"`);
  const apiKey = process.env.SYBIL_API_KEY;
  if (!apiKey) throw new Error("SYBIL_API_KEY is not configured on the server");
  const stepsCap = toInt(opts.maxSteps, MODEL_MAX_STEPS_DEFAULT, 1, MODEL_MAX_STEPS_CAP);
  const temperature = typeof opts.temperature === "number" && Number.isFinite(opts.temperature)
    ? Math.min(2, Math.max(0, opts.temperature))
    : undefined;

  const emitSafe = (e) => { try { emit(e); } catch { /* client gone */ } };
  const scope = effectiveScope(opts.scope);
  const { messages: histMessages, notes, compaction: priorCompaction } = sanitizeHistory(history);
  const toolList = resolveToolset(opts.enabledTools, opts.disabledTools);
  const toolDefs = toolList.map(toApiTool);
  const toolNote = toolList.length ? toolList.map((t) => t.id).join(", ") : "none (no tools enabled)";
  if (notes.length) emitSafe({ type: "notice", text: `History cleaned: ${notes.join("; ")}.` });

  const contextWindow = await modelContextLength(model);
  const toolDefsTokens = charsToTokens(JSON.stringify(toolDefs).length);
  let compaction = priorCompaction ? { ...priorCompaction } : null;
  const systemFor = (comp) => buildSystemPrompt(toolNote, comp?.summary || "");
  const budget = computeBudget({
    contextWindow,
    toolDefsTokens,
    systemTokens: charsToTokens(systemFor(null).length) + 32,
  });

  let carried = histMessages.slice();
  const added = [];
  // messages[0] is the live system prompt; messages[1..] mirrors carried + added.
  const messages = [{ role: "system", content: systemFor(compaction) }, ...carried];
  const usage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
  const compactions = [];
  const promptTokens = () => estimateTokens(messages) + toolDefsTokens;

  const push = (msg) => { messages.push(msg); added.push(msg); };

  // Fold everything older than the kept user boundary into a handoff summary.
  const applyCompaction = async (reason) => {
    const lastUser = findLastUserIndex(messages);
    if (lastUser <= 1) return false; // nothing older than the current user turn
    const keepIdx = chooseKeepBoundary(messages, lastUser, budget.keep);
    if (keepIdx <= 1) return false;
    const tokensBefore = promptTokens();
    emitSafe({ type: "status", status: "compacting earlier conversation into a handoff summary" });
    const older = messages.slice(1, keepIdx);
    const res = await summarizeOlder({ apiKey, model, signal, older, previousSummary: compaction?.summary || "" });
    addUsage(usage, res.usage);
    compaction = {
      summary: res.summary,
      covered: (compaction?.covered || 0) + older.length,
      at: Date.now(),
      summarizer: res.summarizer,
    };
    // Everything in messages[1..keepIdx-1] came from carried (added messages sit
    // after the latest user turn, which keepIdx never passes).
    carried = carried.slice(Math.min(carried.length, keepIdx - 1));
    messages.splice(1, keepIdx - 1);
    messages[0].content = systemFor(compaction);
    const info = {
      type: "compaction",
      covered: older.length,
      totalCovered: compaction.covered,
      summarized: older.length,
      stubbed: 0,
      kept: messages.length - 1,
      tokensBefore,
      tokensAfter: promptTokens(),
      summarizer: res.summarizer,
      reason,
      failed: res.failed || null,
    };
    compactions.push(info);
    emitSafe(info);
    return true;
  };

  // Runs before every model call. Summarizes older turns first; if the current
  // turn alone is still over budget, stubs its oldest tool outputs instead.
  const guard = async (reason) => {
    if (promptTokens() <= budget.trigger) return;
    let compacted = false;
    try {
      compacted = await applyCompaction(reason);
    } catch (e) {
      if (e?.aborted || e?.name === "AbortError" || signal.aborted) throw e;
      // Compaction hiccups must never kill the run — fall through to stubbing.
    }
    if (compacted && promptTokens() <= budget.trigger) return;
    const tokensBefore = promptTokens();
    const { stubbed } = stubOldToolOutputs(messages, budget);
    if (stubbed > 0) {
      const info = {
        type: "compaction",
        covered: 0,
        totalCovered: compaction?.covered || 0,
        summarized: 0,
        stubbed,
        kept: messages.length - 1,
        tokensBefore,
        tokensAfter: promptTokens(),
        summarizer: "stub",
        reason: "tool_results_stubbed",
        failed: null,
      };
      compactions.push(info);
      emitSafe(info);
    }
  };

  let steps = 0;
  let aborted = false;
  let finishReason = null;
  let effectiveModel = model;

  try {
    for (let round = 1; round <= stepsCap; round++) {
      if (signal.aborted) { aborted = true; break; }
      await guard(round === 1 ? "pre_round" : "mid_run");
      if (signal.aborted) { aborted = true; break; }
      steps = round;
      emitSafe({ type: "step", step: round });
      const res = await callSybil({ apiKey, model, messages, tools: toolDefs, toolChoice: "auto", temperature, signal, emit: emitSafe });
      addUsage(usage, res.usage);
      if (res.finishReason) finishReason = res.finishReason;
      if (res.model) effectiveModel = res.model;

      if (!res.toolCalls.length) {
        const content = (res.text || "").trim();
        if (content) push({ role: "assistant", content });
        break;
      }

      push({
        role: "assistant",
        content: res.text || null,
        tool_calls: res.toolCalls.map((tc) => ({ id: tc.id, type: "function", function: { name: tc.name, arguments: tc.arguments || "{}" } })),
      });

      for (const tc of res.toolCalls) {
        if (signal.aborted) { aborted = true; break; }
        let args = {};
        let parseError = null;
        try { args = parseToolArgs(tc.arguments); } catch (e) { parseError = errMessage(e); }
        let rec;
        if (parseError) {
          const startedAt = Date.now();
          emitSafe({ type: "tool_call", call: { id: tc.id, name: tc.name, args: {}, status: "running", startedAt } });
          rec = { id: tc.id, name: tc.name, args: {}, status: "error", error: parseError, startedAt, endedAt: Date.now() };
          emitSafe({ type: "tool_result", call: rec });
        } else {
          rec = await executeTool({ call: { id: tc.id, name: tc.name, args }, tool: getTool(tc.name), signal, emit: emitSafe, scope });
        }
        const toolContent = rec.status === "done"
          ? wrapToolOutputForModel(tc.name, truncate(rec.result ?? "", MODEL_TOOL_RESULT_CHARS))
          : JSON.stringify({ error: rec.error || "tool failed" });
        push({ role: "tool", tool_call_id: tc.id, name: tc.name, content: toolContent });
        if (signal.aborted) { aborted = true; break; }
      }
      if (aborted) break;

      if (round === stepsCap) {
        emitSafe({ type: "status", status: "step limit reached — asking the model to wrap up with what it found" });
        await guard("wrap_up");
        if (signal.aborted) { aborted = true; break; }
        const finalRes = await callSybil({ apiKey, model, messages, tools: null, temperature, signal, emit: emitSafe });
        addUsage(usage, finalRes.usage);
        if (finalRes.finishReason) finishReason = finalRes.finishReason;
        if (finalRes.model) effectiveModel = finalRes.model;
        const content = (finalRes.text || "").trim();
        if (content) push({ role: "assistant", content });
      }
    }
  } catch (e) {
    if (e?.aborted || e?.name === "AbortError" || signal.aborted) {
      aborted = true;
    } else {
      throw e;
    }
  }

  const lastCompaction = compactions.length ? compactions[compactions.length - 1] : null;
  const apiHistory = [...(compaction ? [compactionMessage(compaction)] : []), ...carried, ...added];
  return {
    apiHistory,
    steps,
    aborted,
    usage,
    model: effectiveModel,
    finishReason,
    compaction: lastCompaction
      ? { ...lastCompaction, totalCovered: compaction?.covered || 0, passes: compactions.length }
      : null,
    context: {
      model_window: budget.contextWindow,
      usable_tokens: budget.usable,
      compact_trigger_tokens: budget.trigger,
      keep_recent_tokens: budget.keep,
    },
  };
}
