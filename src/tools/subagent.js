import { defineTool } from "../registry.js";
import { SUBAGENT_ROLE_IDS, runSubagent } from "../subagent.js";

const ROLE_SUMMARY = "planner (alias soundwave), recon, osint, exploit, analyst, reverser, post-exploit, ad, cloud, contracts, phisher, mobile, wireless, iot, ics, dfir, supply-chain, verifier, reporter";

defineTool({
  id: "subagent",
  label: "Spawn specialist sub-agent",
  group: "ops",
  timeoutMs: 420000,
  brief: "Spawn a fresh-context Decepticon-style specialist sub-agent (19 roles) that runs on the Prexzy free AI pool, calls NYX tools itself and returns a final report.",
  description:
    `Delegate a self-contained task to a fresh-context specialist. Roles: ${ROLE_SUMMARY}. ` +
    "The sub-agent does not see this chat: put every fact it needs (targets, hosts, creds, prior evidence, constraints) in task/context. It runs its own loop on Prexzy chat models (nemotron-3-ultra-550b-a55b, chatpro, deepseek-v4-1-flash...) replying with one JSON tool call at a time or a plain-text final report; tool output is wrapped as untrusted data. " +
    "Each role has a curated tool allowlist (reporter is text-only) and optional skill preload (skill slug from skill_search, e.g. 'exploit/web/sqli' or 'ad/kerberoasting'). RoE scope applies to its tool calls. No recursion (subagent cannot call subagent). " +
    "Returns {ok, role, endpoint, model, steps, tool_calls[], answer, ms, error?}. Params: role, task, context, skill, model (pin a Prexzy endpoint), max_steps (default 4, max 8), tools (false = text-only), tool_ids (restrict allowlist), budget_ms (default 240000). " +
    "Use for deep independent work that would flood the main context (full recon sweep, AD path hunt, contract audit, finding verification, final report); call tools directly for quick lookups.",
  parameters: {
    type: "object",
    properties: {
      role: { type: "string", enum: SUBAGENT_ROLE_IDS, description: "Specialist role to spawn." },
      task: { type: "string", description: "What the sub-agent must do and return (be specific: target, goal, deliverable format)." },
      context: { type: "string", description: "Facts/evidence from this conversation the sub-agent needs (targets, IPs, creds, prior tool output, constraints)." },
      skill: { type: "string", description: "Optional playbook slug to preload (from skill_search, e.g. 'recon/active-recon', 'ad/kerberoasting')." },
      model: { type: "string", description: "Optional Prexzy chat endpoint to pin (e.g. '/ai/deepseek-v4-1-flash'); omit to auto-route with failover." },
      max_steps: { type: "integer", description: "Max model turns (default 4, max 8)." },
      tools: { type: "boolean", description: "Set false to forbid tool calls (text-only reasoning, e.g. reporter). Default true = role allowlist." },
      tool_ids: { type: "array", items: { type: "string" }, description: "Optional explicit tool ids to restrict the allowlist to (e.g. ['http_request','dns_lookup'])." },
      budget_ms: { type: "integer", description: "Wall-clock budget in ms (default 240000, max 400000)." },
    },
    required: ["role", "task"],
  },
  async execute(args = {}, ctx = {}) {
    const toolsArg = Array.isArray(args.tool_ids) && args.tool_ids.length ? args.tool_ids : args.tools === false ? false : true;
    return runSubagent({
      role: args.role,
      task: args.task,
      context: args.context || "",
      skill: args.skill || "",
      model: args.model || "",
      max_steps: args.max_steps,
      tools: toolsArg,
      budgetMs: args.budget_ms ?? args.budgetMs,
      signal: ctx.signal,
      scope: ctx.scope || null,
    });
  },
});
