import { allTools, getTool } from "./registry.js";
import { buildSystemPrompt } from "./prompt.js";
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

const MAX_HISTORY_MESSAGES = 50;
const MAX_CONTENT_CHARS = 20000;
const MAX_TOOL_CONTENT_CHARS = 16000;
const MAX_TOOL_CALLS_PER_MSG = 24;
const MAX_TOTAL_CHARS = 420000;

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
  if (!Array.isArray(rawHistory)) return { messages: [], notes: ["history was not an array"], dropped: 0 };

  for (const m of rawHistory) {
    if (!m || typeof m !== "object") { dropped++; continue; }
    const role = String(m.role || "").toLowerCase();
    if (role === "system" || role === "developer") { dropped++; continue; }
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
  while (total > MAX_TOTAL_CHARS && out.length > 2) {
    total -= contentToText(out[0].content).length + 80;
    out.shift();
    trimStart();
    notes.push("trimmed oldest history to fit the context budget");
    break;
  }
  if (dropped > 0) notes.unshift(`ignored ${dropped} invalid or orphaned history message(s)`);
  return { messages: out, notes, dropped };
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
async function callSybil({ apiKey, model, messages, tools, toolChoice, temperature, signal, emit }) {
  const base = sybilBase();
  const body = { model, messages, stream: true };
  if (tools && tools.length) {
    body.tools = tools;
    body.tool_choice = toolChoice || "auto";
  }
  if (typeof temperature === "number" && Number.isFinite(temperature)) body.temperature = temperature;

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

async function executeTool({ call, tool, signal, emit }) {
  const startedAt = Date.now();
  emit({ type: "tool_call", call: { id: call.id, name: call.name, args: call.args, status: "running", startedAt } });
  const finish = (status, payload) => {
    const rec = { id: call.id, name: call.name, args: call.args, status, startedAt, endedAt: Date.now(), ...payload };
    if (rec.result != null) rec.result = truncate(rec.result, EVENT_TOOL_RESULT_CHARS);
    emit({ type: "tool_result", call: rec });
    return rec;
  };
  if (!tool) return finish("error", { error: `unknown tool "${call.name}"` });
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
    const runPromise = Promise.resolve().then(() => tool.execute(call.args, { signal, callId: call.id }));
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
 * opts: { history, model, maxSteps, temperature, enabledTools, disabledTools, signal, emit }
 * Returns { apiHistory, steps, aborted, usage: { inputTokens, outputTokens, totalTokens }, model, finishReason }.
 * apiHistory is the full resulting history (sanitized incoming history + new messages), system prompt excluded.
 */
export async function runAgent(opts) {
  const { history, signal, emit } = opts;
  const model = resolveModel(opts.model);
  if (!model) throw new Error(`unsupported model "${opts.model}"`);
  const apiKey = process.env.SYBIL_API_KEY;
  if (!apiKey) throw new Error("SYBIL_API_KEY is not configured on the server");
  const stepsCap = toInt(opts.maxSteps, 12, 1, 30);
  const temperature = typeof opts.temperature === "number" && Number.isFinite(opts.temperature)
    ? Math.min(2, Math.max(0, opts.temperature))
    : undefined;

  const emitSafe = (e) => { try { emit(e); } catch { /* client gone */ } };
  const { messages: histMessages, notes } = sanitizeHistory(history);
  const toolList = resolveToolset(opts.enabledTools, opts.disabledTools);
  const toolDefs = toolList.map(toApiTool);
  const toolNote = toolList.length ? toolList.map((t) => t.id).join(", ") : "none (no tools enabled)";
  const messages = [{ role: "system", content: buildSystemPrompt(toolNote) }, ...histMessages];
  const added = [];
  const usage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
  if (notes.length) emitSafe({ type: "notice", text: `History cleaned: ${notes.join("; ")}.` });

  let steps = 0;
  let aborted = false;
  let finishReason = null;
  let effectiveModel = model;

  const push = (msg) => { messages.push(msg); added.push(msg); };

  try {
    for (let round = 1; round <= stepsCap; round++) {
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
          rec = await executeTool({ call: { id: tc.id, name: tc.name, args }, tool: getTool(tc.name), signal, emit: emitSafe });
        }
        const toolContent = rec.status === "done"
          ? truncate(rec.result ?? "", MODEL_TOOL_RESULT_CHARS)
          : JSON.stringify({ error: rec.error || "tool failed" });
        push({ role: "tool", tool_call_id: tc.id, name: tc.name, content: toolContent });
        if (signal.aborted) { aborted = true; break; }
      }
      if (aborted) break;

      if (round === stepsCap) {
        emitSafe({ type: "status", status: "step limit reached — asking the model to wrap up with what it found" });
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

  return { apiHistory: [...histMessages, ...added], steps, aborted, usage, model: effectiveModel, finishReason };
}
