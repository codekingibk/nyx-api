import { defineTool } from "../registry.js";
import { fetchText } from "../lib/http.js";
import { truncate } from "../lib/util.js";

const HT_ACTIONS = {
  hostsearch: { path: "hostsearch", what: "reverse DNS / hostnames resolving to or from the target" },
  reverseiplookup: { path: "reverseiplookup", what: "domains hosted on the same IP" },
  dnslookup: { path: "dnslookup", what: "A, MX, NS, TXT, SOA records" },
  whois: { path: "whois", what: "WHOIS registration data" },
  pagelinks: { path: "pagelinks", what: "links found on a page (crawls the URL)" },
  httpheaders: { path: "httpheaders", what: "HTTP response headers" },
};

function cleanTarget(action, raw) {
  let t = String(raw || "").trim();
  if (!t) throw new Error("target is required");
  if (action === "pagelinks" || action === "httpheaders") {
    if (!/^https?:\/\//i.test(t)) t = `http://${t}`;
    return t;
  }
  return t.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
}

function looksLikeError(text) {
  return /API count exceeded|error check your search parameter|API count exceeded - Increase Quota|No records found|NOERROR|nodename nor servname|Timeout|try again/i.test(text) && text.length < 200;
}

defineTool({
  id: "hackertarget_osint",
  label: "HackerTarget OSINT API",
  group: "intel",
  brief: "Query HackerTarget: reverse IP lookup (domains on an IP), host search, DNS lookup, WHOIS, page links and HTTP headers.",
  description:
    "Use the HackerTarget API (https://api.hackertarget.com, free tier ~50 queries/day per IP) for passive/lookup OSINT. Actions: hostsearch (hostnames from reverse DNS of an IP or domain), reverseiplookup (all domains sharing an IP — useful for finding neighbor sites and origin servers), dnslookup (A/MX/NS/TXT/SOA), whois (registration data), pagelinks (links extracted from an URL), httpheaders (response headers). Returns raw records parsed into lines plus key findings. Free API rate limit errors are surfaced clearly.",
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["hostsearch", "reverseiplookup", "dnslookup", "whois", "pagelinks", "httpheaders"], description: "HackerTarget API action" },
      target: { type: "string", description: "IP address, domain, or URL depending on action" },
    },
    required: ["action", "target"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const action = String(args.action || "").toLowerCase();
    const meta = HT_ACTIONS[action];
    if (!meta) throw new Error(`unknown action "${args.action}" — use one of: ${Object.keys(HT_ACTIONS).join(", ")}`);
    const target = cleanTarget(action, args.target);
    const url = `https://api.hackertarget.com/${meta.path}/?q=${encodeURIComponent(target)}`;
    const res = await fetchText(url, { timeoutMs: 30000, headers: { Accept: "text/plain" } });
    const text = String(res.text || "").trim();
    const rateLimited = /API count exceeded/i.test(text);
    const noRecords = /No records found|NOERROR|error check your search parameter/i.test(text) && text.length < 160;
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 600);
    const out = {
      action,
      target,
      source: "api.hackertarget.com",
      status: res.status,
      rate_limited: rateLimited,
      no_records: noRecords,
      line_count: lines.length,
      raw: truncate(text, 9000),
    };
    if (action === "reverseiplookup") {
      const domains = lines.filter((l) => /^[a-z0-9_.-]+\.[a-z]{2,}$/i.test(l));
      out.domains = domains.slice(0, 500);
      out.domain_count = domains.length;
    }
    if (action === "hostsearch") {
      const hosts = lines.map((l) => l.split(/[:,]/)[0].trim()).filter((h) => /^[a-z0-9_.-]+\.[a-z]{2,}$/i.test(h));
      out.hostnames = Array.from(new Set(hosts)).slice(0, 500);
    }
    if (action === "dnslookup" || action === "whois" || action === "httpheaders") out.lines = lines;
    if (rateLimited) out.note = "HackerTarget free quota exceeded (shared per source IP; Render outbound IP is shared). Retry later or use the built-in alternatives (reverse_dns, whois_lookup, dns_lookup, http_headers).";
    if (noRecords) out.note = "HackerTarget returned no records or asked to check the search parameter.";
    return out;
  },
});
