import { defineTool } from "../registry.js";
import { listPrexzy, prexzyChat, prexzyStatus } from "../prexzy.js";
import { SUBAGENT_PREFERRED_ENDPOINTS } from "../subagent.js";

defineTool({
  id: "prexzy_models",
  label: "Prexzy AI endpoint catalog",
  group: "ops",
  timeoutMs: 8000,
  brief: "List/filter the 92 free Prexzy AI endpoints (kind, readiness, latency, verified status) for prexzy_chat and sub-agent model choice.",
  description:
    "Browse the Prexzy APIs AI pool (https://prexzyapis.com, free, no API key): 92 endpoints classified as chat, code, image, image-edit, video, special, utility. " +
    "Each entry shows path, name, desc, kind, prompt param, last verified test (ok/ms), and runtime health (ewma latency, fails, cooldown). " +
    "Use kind='chat' + ready=true to see the endpoints currently usable for text reasoning (34 verified chat endpoints, e.g. /ai/chatpro, /ai/deepseek-v4-1-flash, /ai/nemotron-3-ultra-550b-a55b). " +
    "Params: kind (chat|code|image|image-edit|video|special|utility), query (keyword), ready (only cooled-down-free endpoints), limit (1-92, default 20). Returns counts and status summary.",
  parameters: {
    type: "object",
    properties: {
      kind: { type: "string", description: "Filter by kind: chat, code, image, image-edit, video, special, utility." },
      query: { type: "string", description: "Keyword filter over path, name and description (e.g. 'deepseek', 'image', 'chat')." },
      ready: { type: "boolean", description: "Only endpoints that are not cooling down and have a working verified/observed record." },
      limit: { type: "integer", description: "Max entries to return (1-92, default 20)." },
    },
  },
  async execute(args = {}) {
    const res = listPrexzy({
      kind: args.kind,
      query: args.query,
      ready: args.ready === true,
      limit: Number(args.limit) || 20,
    });
    return { ...res, status: prexzyStatus() };
  },
});

defineTool({
  id: "prexzy_chat",
  label: "Prexzy AI chat",
  group: "ops",
  timeoutMs: 180000,
  brief: "Ask the free Prexzy AI pool (92 endpoints, 34 verified chat models like DeepSeek V4.1 Flash, Nemotron 3 Ultra 550B, ChatPro) with automatic failover.",
  description:
    "Send one prompt to the Prexzy free AI pool (https://prexzyapis.com — keyless, 92 AI endpoints). Without endpoint, ranks the 34 verified chat endpoints (preferred: nemotron-3-ultra-550b-a55b, chatpro, deepseek-v4-1-flash, deepseek-v4-flash, aichat-zag...) by latency and runtime health, and fails over to the next on error/rate-limit with 3-minute cooldowns. " +
    "With endpoint (e.g. '/ai/deepseek-v4-1-flash', 'chatpro', 'aiwriter-chat'), calls that one endpoint directly. Prompt is sent in the query string, so it is capped at ~7400 URL-encoded chars (longer prompts are truncated and flagged). " +
    "Returns ok, text, endpoint, model, usage, ms, attempts[] (or error). Use for drafts, summaries, classification, translations, report polish, or a second model opinion. Params: prompt (required), system (prepended instructions), endpoint, timeout_ms (max 240000).",
  parameters: {
    type: "object",
    properties: {
      prompt: { type: "string", description: "The user prompt / question to send." },
      system: { type: "string", description: "Optional system-style instructions prepended to the prompt." },
      endpoint: { type: "string", description: "Optional specific Prexzy endpoint: '/ai/deepseek-v4-1-flash', 'deepseek-v4-1-flash', 'chatpro'. Omit to auto-route with failover." },
      timeout_ms: { type: "integer", description: "Total timeout in ms (8000-240000, default 120000)." },
    },
    required: ["prompt"],
  },
  async execute(args = {}, ctx = {}) {
    let res;
    try {
      res = await prexzyChat({
        prompt: args.prompt,
        system: args.system || "",
        endpoint: args.endpoint || "",
        timeoutMs: Number(args.timeout_ms) || 120000,
        attempts: 3,
        signal: ctx.signal,
        preferred: SUBAGENT_PREFERRED_ENDPOINTS,
      });
    } catch (e) {
      return { ok: false, text: null, endpoint: null, model: null, ms: 0, attempts: [], error: String(e?.message || e) };
    }
    const out = {
      ok: res.ok,
      text: res.text || null,
      endpoint: res.endpoint || null,
      model: res.model || null,
      usage: res.usage || null,
      ms: res.ms,
      attempts: res.attempts || [],
    };
    if (res.truncated_input) out.truncated_input = true;
    if (!res.ok) out.error = res.error || "Prexzy pool failed";
    return out;
  },
});
