import { defineTool } from "../registry.js";
import { findingAdd, findingReport, findingUpdate, findingsList, OBJECTIVE_STATUSES, opplan, roeScopeAction, SEVERITIES } from "../ops.js";
import { runSubagent } from "../subagent.js";

const ENGAGEMENT_NOTE = "Engagement state is in-memory on the API process (24 h TTL), keyed by engagement id (default 'default'); use the same id across opplan/finding calls.";

defineTool({
  id: "opplan",
  label: "OPPLAN objective tracker",
  group: "ops",
  timeoutMs: 5000,
  brief: "Decepticon-style OPPLAN: create, track and update engagement objectives (pending/in_progress/passed/blocked/skipped) with progress counts and a markdown table.",
  description:
    "Maintain the engagement plan as ordered objectives. Actions: get (default, show plan), set (replace plan with objectives[] or one title), add (append title or objectives[]), update (change status/title/note of objective id, e.g. 'O1'), remove (delete by id), reset (clear plan). " +
    "Statuses: pending, in_progress, passed, blocked, skipped (aliases done/failed/active accepted). Returns plan_id, objectives[], counts, progress 'X/Y done', markdown table. " +
    `Use a fresh plan_id per engagement/target. ${ENGAGEMENT_NOTE}`,
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["get", "set", "add", "update", "remove", "reset"], description: "Operation to perform (default get)." },
      plan_id: { type: "string", description: "Plan identifier (default 'default')." },
      id: { type: "string", description: "Objective id for update/remove (e.g. 'O1')." },
      title: { type: "string", description: "Objective text for add/set/update." },
      status: { type: "string", enum: OBJECTIVE_STATUSES, description: "Status for add/set/update." },
      note: { type: "string", description: "Short note (result, blocker, evidence pointer)." },
      objectives: { type: "array", items: { type: "object", properties: { id: { type: "string" }, title: { type: "string" }, status: { type: "string" }, note: { type: "string" } } }, description: "Batch objectives for set/add: [{id?, title, status?, note?}]." },
    },
  },
  async execute(args = {}) {
    return opplan(args);
  },
});

defineTool({
  id: "finding",
  label: "Findings ledger + verifier + report",
  group: "ops",
  timeoutMs: 400000,
  brief: "Findings ledger: add/list/update findings with evidence, run the independent verifier sub-agent (CONFIRMED/REFUTED/UNCERTAIN), and build markdown + SARIF 2.1.0 reports.",
  description:
    "Track engagement findings and turn them into a report. Actions: " +
    "add (title, severity critical|high|medium|low|info, target, evidence, repro, impact, remediation, cve, cvss 0-10, refs[] -> returns id F1..), " +
    "list (default; returns findings, counts, table), update (id + status unverified|verified|rejected|likely, verdict, confidence, verification, remediation, severity, cvss), " +
    "verify (id: spawns the fresh-context verifier sub-agent on the Prexzy pool, which re-checks the evidence with safe read-only tool calls and returns VERDICT: CONFIRMED|REFUTED|UNCERTAIN + CONFIDENCE; the verdict is stored: verified/rejected/likely), " +
    "report (renders the full engagement report: markdown + SARIF 2.1.0 JSON; optional author, target). " +
    `Verify every claimed vulnerability before reporting it. ${ENGAGEMENT_NOTE}`,
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["add", "list", "update", "verify", "report"], description: "Operation (default list)." },
      engagement: { type: "string", description: "Engagement id (default 'default')." },
      id: { type: "string", description: "Finding id for update/verify (e.g. 'F1')." },
      title: { type: "string", description: "Finding title (add)." },
      severity: { type: "string", enum: SEVERITIES, description: "Severity: critical, high, medium, low, info." },
      cvss: { type: "number", description: "CVSS score 0-10." },
      target: { type: "string", description: "Affected target (URL, host, IP:port, file)." },
      evidence: { type: "string", description: "Exact evidence: request/response excerpt, command output, proof value." },
      repro: { type: "string", description: "Reproduction steps." },
      impact: { type: "string", description: "Business/technical impact." },
      remediation: { type: "string", description: "Fix recommendation." },
      cve: { type: "string", description: "CVE id if applicable." },
      refs: { type: "array", items: { type: "string" }, description: "Reference URLs." },
      status: { type: "string", enum: ["unverified", "verified", "rejected", "likely"], description: "Status for update." },
      verdict: { type: "string", description: "Verdict text for update." },
      confidence: { type: "string", description: "Confidence for update (high|medium|low)." },
      verification: { type: "string", description: "Verification notes for update." },
      author: { type: "string", description: "Report author (report)." },
    },
  },
  async execute(args = {}, ctx = {}) {
    const act = String(args.action || "list").trim().toLowerCase();
    if (act === "add") return findingAdd(args);
    if (act === "list" || act === "get") return findingsList(args);
    if (act === "update") return findingUpdate(args);
    if (act === "report") return findingReport(args);
    if (act === "verify") {
      if (ctx?.subagent) throw new Error("finding action=verify runs the verifier sub-agent and can only be requested by the main agent");
      const engagement = String(args.engagement || "default").trim().slice(0, 64) || "default";
      if (!args.id) throw new Error("action=verify needs id (e.g. 'F1')");
      const list = findingsList({ engagement });
      const f = list.findings.find((x) => x.id.toLowerCase() === String(args.id).toLowerCase());
      if (!f) throw new Error(`finding "${args.id}" not found — ${list.findings.length ? list.findings.map((x) => x.id).join(", ") : "ledger is empty"}`);
      const claim = {
        id: f.id,
        title: f.title,
        severity: f.severity,
        cvss: f.cvss,
        cve: f.cve,
        target: f.target,
        impact: f.impact,
        evidence: f.evidence,
        repro: f.repro,
        refs: f.refs,
      };
      const r = await runSubagent({
        role: "verifier",
        task: `Independently verify finding ${f.id} "${f.title}" claimed at severity ${f.severity}${f.cvss != null ? ` (CVSS ${f.cvss})` : ""} against ${f.target || "the target in the evidence"}. Check whether the evidence truly proves the claim, re-test it with at most 2 safe read-only tool calls if a target is given, and judge whether the severity is justified. End with the VERDICT line.`,
        context: JSON.stringify(claim),
        max_steps: 2,
        tools: true,
        budgetMs: 150000,
        signal: ctx?.signal,
        scope: ctx?.scope || null,
      });
      if (!r.ok) throw new Error(`verifier sub-agent failed: ${r.error || "unknown error"}`);
      const answer = String(r.answer || "");
      const vm = answer.match(/VERDICT:\s*\**\s*(CONFIRMED|REFUTED|UNCERTAIN)/i);
      const cm = answer.match(/CONFIDENCE:\s*\**\s*(HIGH|MEDIUM|LOW)/i);
      const verdict = vm ? vm[1].toUpperCase() : "UNCERTAIN";
      const status = verdict === "CONFIRMED" ? "verified" : verdict === "REFUTED" ? "rejected" : "likely";
      const confidence = cm ? cm[1].toLowerCase() : "unknown";
      const updated = findingUpdate({
        engagement,
        id: f.id,
        status,
        verdict,
        confidence,
        verification: answer.slice(0, 6000),
        verified_by: `verifier sub-agent (${r.endpoint || "prexzy"}${r.model ? ` / ${r.model}` : ""})`,
      });
      return {
        ...updated,
        verification_run: {
          ok: true,
          role: "verifier",
          endpoint: r.endpoint,
          model: r.model,
          steps: r.steps,
          tool_calls: r.tool_calls,
          verdict,
          verdict_line_found: Boolean(vm),
          confidence,
          ms: r.ms,
          answer,
        },
      };
    }
    throw new Error(`unknown finding action "${args.action}" — use add, list, update, verify, report`);
  },
});

defineTool({
  id: "roe_scope",
  label: "Rules of Engagement scope gate",
  group: "ops",
  timeoutMs: 5000,
  brief: "Set and check the authorized scope (allow/deny domains, *.domain, IPs, CIDRs). Once set, the agent's active network/web/scan tools are blocked for out-of-scope targets.",
  description:
    "Enforce Rules of Engagement. Actions: " +
    "set (allow[] required + deny[] optional, ttl_minutes default 480 max 1440 -> activates the global gate), " +
    "get (current scope + expiry), clear (deactivate), " +
    "check (target or targets[] -> allowed true/false with the matching rule). " +
    "Rules accept domains ('example.com' covers its subdomains), wildcards ('*.example.com'), IPv4 ('10.0.0.5') and CIDR ('10.0.0.0/24'); deny wins over allow. " +
    "While active, every active-group tool call (network, web, services, kali, recon) is checked against the scope before it runs and blocked with 'Blocked by RoE scope' if any target is not authorized; passive intel/crypto/code tools are not gated. " +
    "The /api/agent request body may also carry its own scope {allow, deny} which overrides the global one for that run.",
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["get", "set", "check", "clear"], description: "Operation (default get)." },
      allow: { type: "array", items: { type: "string" }, description: "Authorized targets: domains, *.domain, IPs, CIDRs (set)." },
      deny: { type: "array", items: { type: "string" }, description: "Explicitly excluded targets (set)." },
      ttl_minutes: { type: "integer", description: "Minutes until the scope expires (default 480, max 1440)." },
      target: { type: "string", description: "Single target to check (check)." },
      targets: { type: "array", items: { type: "string" }, description: "Targets to check (check)." },
    },
  },
  async execute(args = {}) {
    return roeScopeAction(args);
  },
});
