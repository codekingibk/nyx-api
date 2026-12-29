import { defineTool, allTools, GROUP_LABELS } from "../registry.js";

defineTool({
  id: "tool_catalog",
  label: "Tool catalog search",
  group: "meta",
  brief: "Search and list the agent's own tool library: filter by group or keyword, get full descriptions or compact ids.",
  description:
    "Introspect the Nyx tool registry. Lists tool groups with counts and lets the agent search for the right tool by keyword or group. Use verbose=false for a compact id+group+brief list, or pass a tool id to get its full description and JSON parameter schema. Useful when unsure which tool fits a task or to confirm exact parameter names before calling.",
  parameters: {
    type: "object",
    properties: {
      group: { type: "string", description: "Filter by group (recon, network, web, services, intel, crypto, payloads, code, kali, meta, ops)" },
      search: { type: "string", description: "Keyword search across id, label, brief and description" },
      tool_id: { type: "string", description: "Return full schema for one tool id" },
      verbose: { type: "boolean", description: "Include full descriptions and parameter schemas (default false)" },
    },
  },
  timeoutMs: 5000,
  async execute(args) {
    const tools = allTools();
    const groups = {};
    for (const [g, label] of Object.entries(GROUP_LABELS)) groups[g] = { label, count: 0 };
    for (const t of tools) {
      if (!groups[t.group]) groups[t.group] = { label: t.group, count: 0 };
      groups[t.group].count++;
    }
    if (args.tool_id) {
      const t = tools.find((x) => x.id === String(args.tool_id).trim());
      if (!t) throw new Error(`no tool with id "${args.tool_id}"`);
      return { tool: { id: t.id, label: t.label, group: t.group, brief: t.brief, description: t.description, parameters: t.parameters, timeoutMs: t.timeoutMs } };
    }
    let list = tools;
    if (args.group) list = list.filter((t) => t.group === String(args.group).toLowerCase());
    if (args.search) {
      const q = String(args.search).toLowerCase();
      const terms = q.split(/\s+/).filter(Boolean);
      list = list.filter((t) => {
        const hay = `${t.id} ${t.label} ${t.brief} ${t.description} ${t.group}`.toLowerCase();
        return terms.every((term) => hay.includes(term));
      });
    }
    const verbose = args.verbose === true;
    return {
      total_tools: tools.length,
      matched: list.length,
      groups: Object.entries(groups).map(([id, g]) => ({ id, label: g.label, count: g.count })),
      tools: list.map((t) => (verbose ? { id: t.id, label: t.label, group: t.group, brief: t.brief, description: t.description, parameters: t.parameters } : { id: t.id, group: t.group, brief: t.brief })),
    };
  },
});
