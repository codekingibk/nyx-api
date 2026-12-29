import { defineTool } from "../registry.js";
import { loadSkill, skillCount, skillSearch } from "../skills.js";

defineTool({
  id: "skill_search",
  label: "Skill playbook search",
  group: "meta",
  timeoutMs: 5000,
  brief: "Search 328 red-team field playbooks (web exploits, AD, cloud, recon, post-exploit, reversing, wireless, ICS/IoT, mobile, DFIR, LLM red-team, supply chain, OSINT) by keyword or domain; returns slugs for load_skill.",
  description:
    "Search the Nyx skillbook: 328 markdown playbooks from the Decepticon library (Apache-2.0). Domains: exploit, recon, post-exploit, ad, cloud, contracts, analyst, reverser, wireless, iot, ics, mobile, phisher, dfir, osint, supply-chain, soundwave, plugins/*, shared/*. " +
    "Call this BEFORE improvising on any technique: search by technique, product or tool ('sqli sqlmap', 'kerberoast', 'ssrf metadata', 'ssti', 'jwt', 'frida', 'evilginx', 'modbus', 'prompt injection'). " +
    "Returns slug, name, domain, description, when_to_use, files count. Then load_skill the best slug. " +
    "No query lists domains and first skills. Params: query, domain (e.g. exploit, recon, ad), group (standard|plugins|shared), limit (1-40, default 12).",
  parameters: {
    type: "object",
    properties: {
      query: { type: "string", description: "Technique, product or tool keywords (e.g. 'sql injection sqlmap', 'kerberos', 'jwt', 'ssrf')." },
      domain: { type: "string", description: "Restrict to a domain: exploit, recon, post-exploit, ad, cloud, contracts, analyst, reverser, wireless, iot, ics, mobile, phisher, dfir, osint, supply-chain, plugins/llm-redteam, shared/adversary-emulation." },
      group: { type: "string", description: "Restrict to standard, plugins or shared." },
      limit: { type: "integer", description: "Max results (1-40, default 12)." },
    },
  },
  async execute(args) {
    const res = skillSearch({
      query: args?.query,
      domain: args?.domain,
      group: args?.group,
      limit: args?.limit,
    });
    return { ...res, total_playbooks: skillCount() };
  },
});

defineTool({
  id: "load_skill",
  label: "Load skill playbook",
  group: "meta",
  timeoutMs: 5000,
  brief: "Load the full markdown playbook (SKILL.md or a reference file) for a skill slug; exact commands, flags and decision rules to run via kali_exec or NYX tools.",
  description:
    "Load one playbook from the Nyx skillbook: returns the markdown of SKILL.md (or a file inside its folder) with exact commands, payloads, tool flags, decision tables and anti-patterns. Run those commands with kali_exec on the Kali box or map them to a dedicated Nyx tool. " +
    "Adapt Decepticon names: bash -> kali_exec, read_file/write_file/ls -> files on the Kali box, skill_search/load_skill -> these tools; ignore task, opplan*, kg_*, ops_* which do not exist here. " +
    "Params: skill (required: slug or name from skill_search, e.g. 'exploit/web/sqli' or 'sqli'); file (optional relative path inside the skill folder such as 'references/attack-paths.md'; default SKILL.md). " +
    "Returns slug, domain, path, bytes, truncated, files and content (capped at 60000 chars).",
  parameters: {
    type: "object",
    properties: {
      skill: { type: "string", description: "Skill slug or name from skill_search (e.g. 'exploit/web/sqli', 'recon/active-recon', 'plugins/llm-redteam/t01-prompt-injection')." },
      file: { type: "string", description: "Optional relative path inside the skill folder (e.g. 'references/attack-paths.md'). Defaults to SKILL.md." },
    },
    required: ["skill"],
  },
  async execute(args) {
    return loadSkill(args?.skill, args?.file);
  },
});
