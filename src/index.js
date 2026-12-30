import express from "express";
import { allTools, getTool, GROUP_LABELS, publicCatalog } from "./registry.js";
import { runAgent, resolveModel, SYBIL_MODELS, DEFAULT_MODEL } from "./agent.js";
import { skillCatalog, skillCount, skillFileCount } from "./skills.js";
import { listPrexzy, prexzyEndpointCount, prexzyStatus } from "./prexzy.js";
import { isPrexzyModel, prexzyModelIds, resolvePrexzyModel, runPrexzyAgent } from "./prexzy-agent.js";
import { SUBAGENT_PREFERRED_ENDPOINTS, SUBAGENT_ROLE_IDS, subagentRoles } from "./subagent.js";
import { effectiveScope } from "./ops.js";
import { errMessage } from "./lib/util.js";

// Tool modules self-register with the registry on import.
import "./tools/crypto.js";
import "./tools/dns.js";
import "./tools/intel.js";
import "./tools/network.js";
import "./tools/payloads.js";
import "./tools/recon.js";
import "./tools/services-db.js";
import "./tools/services-http.js";
import "./tools/services-k8s.js";
import "./tools/services-mail.js";
import "./tools/services-misc.js";
import "./tools/services-redis.js";
import "./tools/services-ssh.js";
import "./tools/web-auth.js";
import "./tools/web-cmdi.js";
import "./tools/web-cors.js";
import "./tools/web-discovery.js";
import "./tools/web-fingerprint.js";
import "./tools/web-injection.js";
import "./tools/web-jwt.js";
import "./tools/web-nosql.js";
import "./tools/code.js";
import "./tools/kali.js";
import "./tools/meta.js";
import "./tools/osint-code.js";
import "./tools/osint-dorks.js";
import "./tools/osint-email.js";
import "./tools/osint-hackertarget.js";
import "./tools/osint-metadata.js";
import "./tools/osint-misc.js";
import "./tools/osint-pwned.js";
import "./tools/osint-subdomains.js";
import "./tools/skills.js";
import "./tools/prexzy.js";
import "./tools/subagent.js";
import "./tools/ops.js";

const SERVICE = "nyx-api";
const VERSION = "3.1.0";
const JSON_LIMIT = "16mb";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", true);
app.use(express.json({ limit: JSON_LIMIT }));

/* --------------------------------- helpers -------------------------------- */

function clientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) return xff.split(",")[0].trim();
  if (Array.isArray(xff) && xff.length) return String(xff[0]).split(",")[0].trim();
  return req.ip || req.socket?.remoteAddress || "unknown";
}

const rateBuckets = new Map();
const bucketCleanup = setInterval(() => {
  const now = Date.now();
  for (const [key, arr] of rateBuckets) {
    const fresh = arr.filter((t) => now - t < 3600_000);
    if (fresh.length) rateBuckets.set(key, fresh);
    else rateBuckets.delete(key);
  }
}, 300_000);
bucketCleanup.unref?.();

/** Sliding-window limiter. limits: [{ windowMs, max }]. Returns { ok } or { ok:false, retryAfter }. */
function checkRate(key, limits) {
  const now = Date.now();
  const longest = Math.max(...limits.map((l) => l.windowMs));
  const arr = (rateBuckets.get(key) || []).filter((t) => now - t < longest);
  for (const l of limits) {
    const inWindow = arr.filter((t) => now - t < l.windowMs);
    if (inWindow.length >= l.max) {
      const retryAfter = Math.max(1, Math.ceil((l.windowMs - (now - inWindow[0])) / 1000));
      rateBuckets.set(key, arr);
      return { ok: false, retryAfter };
    }
  }
  arr.push(now);
  rateBuckets.set(key, arr);
  return { ok: true };
}

const AGENT_LIMITS = [
  { windowMs: 60_000, max: 20 },
  { windowMs: 3600_000, max: 200 },
];
const TOOL_LIMITS = [
  { windowMs: 60_000, max: 240 },
  { windowMs: 3600_000, max: 2400 },
];

const concurrency = { total: 0, byIp: new Map() };
function acquireSlot(ip, maxPerIp, maxTotal) {
  const curIp = concurrency.byIp.get(ip) || 0;
  if (concurrency.total >= maxTotal || curIp >= maxPerIp) return null;
  concurrency.total++;
  concurrency.byIp.set(ip, curIp + 1);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    concurrency.total = Math.max(0, concurrency.total - 1);
    const n = (concurrency.byIp.get(ip) || 1) - 1;
    if (n <= 0) concurrency.byIp.delete(ip);
    else concurrency.byIp.set(ip, n);
  };
}

/* --------------------------------- middleware ----------------------------- */

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, Accept");
  res.setHeader("Access-Control-Max-Age", "86400");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (req.path.startsWith("/api/") || req.path === "/health") res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});

app.use((req, res, next) => {
  if (req.method === "GET" && (req.path === "/health" || req.path === "/api/tools")) return next();
  const started = Date.now();
  res.on("finish", () => {
    console.log(`${new Date().toISOString()} ${req.method} ${req.path} ${res.statusCode} ${Date.now() - started}ms ip=${clientIp(req)}`);
  });
  next();
});

/* ---------------------------------- routes -------------------------------- */

app.get("/", (req, res) => {
  res.json({
    ok: true,
    service: SERVICE,
    version: VERSION,
    description: "NYX offensive agent backend — live hacking + OSINT tool library, Sybil model proxy and Prexzy free-pool agent.",
    endpoints: ["GET /health", "GET /api/tools", "GET /api/skills", "GET /api/prexzy", "GET /api/agents", "POST /api/tool", "POST /api/agent"],
    tools: allTools().length,
    skills: skillCount(),
    subagents: SUBAGENT_ROLE_IDS.length,
    prexzy_endpoints: prexzyEndpointCount(),
    prexzy_models: prexzyModelIds().length,
    default_model: DEFAULT_MODEL,
    models: SYBIL_MODELS,
    prexzy_model_ids: prexzyModelIds(),
  });
});

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: SERVICE,
    version: VERSION,
    tools: allTools().length,
    skills: skillCount(),
    subagents: SUBAGENT_ROLE_IDS.length,
    prexzy: prexzyEndpointCount(),
    prexzy_models: prexzyModelIds().length,
    sybil_configured: Boolean(process.env.SYBIL_API_KEY),
    default_model: DEFAULT_MODEL,
    uptime_s: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

app.get("/api/prexzy", (req, res) => {
  const list = listPrexzy({ limit: 92 });
  res.json({ ok: true, ...prexzyStatus(), models: prexzyModelIds(), endpoints: list.endpoints });
});

app.get("/api/agents", (req, res) => {
  res.json({
    ok: true,
    count: SUBAGENT_ROLE_IDS.length,
    roles: subagentRoles(),
    pool: prexzyStatus(),
    preferred_endpoints: SUBAGENT_PREFERRED_ENDPOINTS,
  });
});

app.get("/api/tools", (req, res) => {
  const tools = publicCatalog();
  res.json({ ok: true, count: tools.length, groups: GROUP_LABELS, tools });
});

app.get("/api/skills", (req, res) => {
  const cat = skillCatalog();
  res.json({ ok: true, count: cat.count, file_count: skillFileCount(), domains: cat.domains, skills: cat.skills });
});

app.post("/api/tool", async (req, res) => {
  const started = Date.now();
  const ip = clientIp(req);
  const rl = checkRate(`tool:${ip}`, TOOL_LIMITS);
  if (!rl.ok) {
    res.setHeader("Retry-After", String(rl.retryAfter));
    return res.status(429).json({ ok: false, error: `rate limit exceeded — retry in ${rl.retryAfter}s` });
  }
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const id = typeof body.id === "string" ? body.id.trim() : "";
  if (!id) return res.status(400).json({ ok: false, error: "tool id is required" });
  const tool = getTool(id);
  if (!tool) return res.status(404).json({ ok: false, error: `unknown tool "${id}"` });
  const args = body.args && typeof body.args === "object" && !Array.isArray(body.args) ? body.args : {};
  const release = acquireSlot(ip, 6, 16);
  if (!release) return res.status(429).json({ ok: false, error: "too many concurrent tool runs — wait for one to finish" });

  const timeoutMs = (tool.timeoutMs || 60000) + 2000;
  let timer;
  let clientGone = false;
  const onClose = () => { if (!res.writableEnded) clientGone = true; };
  res.on("close", onClose);
  try {
    const scope = effectiveScope(body.scope);
    const runPromise = Promise.resolve().then(() => tool.execute(args, { callId: id, scope }));
    runPromise.catch(() => {});
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`tool "${id}" timed out after ${tool.timeoutMs || 60000}ms`)), timeoutMs);
    });
    const result = await Promise.race([runPromise, timeoutPromise]);
    if (clientGone || res.writableEnded) return;
    res.json({ ok: true, id, result, elapsed_ms: Date.now() - started });
  } catch (e) {
    if (clientGone || res.writableEnded) return;
    res.status(200).json({ ok: false, id, error: errMessage(e), elapsed_ms: Date.now() - started });
  } finally {
    clearTimeout(timer);
    res.removeListener("close", onClose);
    release();
  }
});

app.post("/api/agent", async (req, res) => {
  const ip = clientIp(req);
  const body = req.body && typeof req.body === "object" ? req.body : {};

  // Prexzy models run the same agent loop as a free pool (no Sybil key needed);
  // everything else resolves against the Sybil allowlist.
  let prexzyModel = null;
  let sybilModel = null;
  if (isPrexzyModel(body.model)) {
    try {
      prexzyModel = resolvePrexzyModel(body.model);
    } catch (e) {
      return res.status(400).json({ ok: false, error: errMessage(e), models: prexzyModelIds() });
    }
  } else {
    if (!process.env.SYBIL_API_KEY) {
      return res.status(503).json({ ok: false, error: "SYBIL_API_KEY is not configured on the server." });
    }
    sybilModel = resolveModel(body.model);
    if (!sybilModel) {
      return res.status(400).json({
        ok: false,
        error: `unsupported model "${body.model}"`,
        models: [...SYBIL_MODELS.map((m) => m.id), ...prexzyModelIds()],
      });
    }
  }
  if (!Array.isArray(body.history)) {
    return res.status(400).json({ ok: false, error: "history must be an array of chat messages" });
  }
  const rl = checkRate(`agent:${ip}`, AGENT_LIMITS);
  if (!rl.ok) {
    res.setHeader("Retry-After", String(rl.retryAfter));
    return res.status(429).json({ ok: false, error: `rate limit exceeded — retry in ${rl.retryAfter}s` });
  }
  const release = acquireSlot(ip, 3, 12);
  if (!release) return res.status(429).json({ ok: false, error: "too many concurrent agent runs — wait for one to finish" });

  res.status(200);
  res.set({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  if (typeof res.flushHeaders === "function") res.flushHeaders();

  let finished = false;
  let clientGone = false;
  const ctrl = new AbortController();
  const onClose = () => {
    if (finished) return;
    clientGone = true;
    ctrl.abort(new Error("client disconnected"));
  };
  res.on("close", onClose);

  const send = (obj) => {
    if (clientGone || res.writableEnded) return;
    try { res.write(`data: ${JSON.stringify(obj)}\n\n`); } catch { /* socket gone */ }
  };
  const heartbeat = setInterval(() => {
    if (clientGone || res.writableEnded) return;
    try { res.write(": heartbeat\n\n"); } catch { /* socket gone */ }
  }, 15000);
  heartbeat.unref?.();

  const started = Date.now();
  try {
    const result = prexzyModel
      ? await runPrexzyAgent({
          history: body.history,
          model: prexzyModel.id,
          maxSteps: body.maxSteps,
          enabledTools: body.enabledTools,
          disabledTools: body.disabledTools,
          scope: body.scope,
          signal: ctrl.signal,
          emit: send,
        })
      : await runAgent({
          history: body.history,
          model: sybilModel,
          maxSteps: body.maxSteps,
          temperature: body.temperature,
          enabledTools: body.enabledTools,
          disabledTools: body.disabledTools,
          scope: body.scope,
          signal: ctrl.signal,
          emit: send,
        });
    if (!clientGone) {
      const compactNote = result.compaction ? ` compacted=${result.compaction.totalCovered} (${result.compaction.summarizer})` : "";
      console.log(`${new Date().toISOString()} AGENT done model=${result.model} steps=${result.steps} aborted=${result.aborted} msgs=${result.apiHistory.length}${compactNote} elapsed=${Date.now() - started}ms`);
      send({
        type: "done",
        apiHistory: result.apiHistory,
        steps: result.steps,
        aborted: result.aborted,
        usage: result.usage,
        model: result.model,
        finishReason: result.finishReason || null,
        compaction: result.compaction || null,
        context: result.context || null,
      });
    }
  } catch (e) {
    const message = errMessage(e);
    if (!clientGone) {
      console.error(`${new Date().toISOString()} AGENT error: ${message}`);
      send({ type: "error", error: message });
    }
  } finally {
    finished = true;
    clearInterval(heartbeat);
    res.removeListener("close", onClose);
    release();
    if (!res.writableEnded) {
      try { res.end(); } catch { /* noop */ }
    }
  }
});

app.use((req, res) => {
  res.status(404).json({ ok: false, error: `not found: ${req.method} ${req.path}` });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) { try { res.end(); } catch { /* noop */ } return; }
  if (err?.type === "entity.too.large") {
    return res.status(413).json({ ok: false, error: "request body too large (limit 16mb)" });
  }
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({ ok: false, error: "invalid JSON body" });
  }
  console.error("unhandled error", err);
  res.status(500).json({ ok: false, error: errMessage(err) });
});

/* ---------------------------------- boot ---------------------------------- */

process.on("unhandledRejection", (reason) => {
  console.error(`${new Date().toISOString()} unhandledRejection:`, reason);
});
process.on("uncaughtException", (err) => {
  console.error(`${new Date().toISOString()} uncaughtException:`, err);
});

const PORT = Number(process.env.PORT) || 8787;
const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(`${SERVICE} v${VERSION} listening on :${PORT} — ${allTools().length} tools registered, default model ${DEFAULT_MODEL}`);
});

function shutdown(sig) {
  console.log(`${sig} received, shutting down`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

export { app, server };
