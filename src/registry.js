export const GROUP_LABELS = {
  recon: "Reconnaissance",
  network: "Network",
  web: "Web Security",
  services: "Service Audit",
  intel: "Intel & OSINT",
  crypto: "Crypto & Codecs",
  payloads: "Payloads",
  code: "Code Execution",
  kali: "Kali Box",
  meta: "Agent Utilities",
  ops: "Sub-agents & Ops",
};

const tools = [];
const byId = new Map();

export function defineTool(def) {
  if (!def || !def.id) throw new Error("tool definition needs an id");
  if (byId.has(def.id)) throw new Error(`duplicate tool id: ${def.id}`);
  const tool = {
    id: def.id,
    label: def.label || def.id,
    group: def.group || "recon",
    brief: def.brief || def.description || def.label || def.id,
    description: def.description || def.brief || def.label || def.id,
    parameters: def.parameters || { type: "object", properties: {} },
    timeoutMs: def.timeoutMs || 60000,
    execute: def.execute,
  };
  if (typeof tool.execute !== "function") throw new Error(`tool ${def.id} has no execute function`);
  tools.push(tool);
  byId.set(tool.id, tool);
  return tool;
}

export function allTools() {
  return tools;
}

export function getTool(id) {
  return byId.get(id);
}

export function publicTool(t) {
  return {
    id: t.id,
    label: t.label,
    group: t.group,
    brief: t.brief,
    description: t.description,
    parameters: t.parameters,
  };
}

export function publicCatalog() {
  return tools.map(publicTool);
}
