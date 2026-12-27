import dns from "node:dns/promises";
import { defineTool } from "../registry.js";
import { fetchJson } from "../lib/http.js";
import { toInt } from "../lib/util.js";

const PERM_WORDS = [
  "dev", "develop", "development", "stage", "staging", "stg", "prod", "production", "test", "testing", "qa", "uat",
  "preprod", "pre", "demo", "sandbox", "lab", "beta", "alpha", "gamma", "canary", "internal", "intranet", "corp",
  "private", "secure", "vpn", "remote", "portal", "admin", "administrator", "manage", "management", "panel", "cpanel",
  "dashboard", "api", "api-dev", "api-staging", "api-prod", "apiv2", "v2", "v1", "gateway", "gw", "backend", "frontend",
  "web", "www2", "www3", "m", "mobile", "app", "apps", "static", "assets", "cdn", "images", "img", "media", "files",
  "upload", "uploads", "download", "downloads", "backup", "backups", "bak", "old", "new", "legacy", "archive", "temp",
  "tmp", "s3", "storage", "db", "database", "mysql", "postgres", "redis", "mongo", "elastic", "kibana", "grafana",
  "prometheus", "metrics", "logs", "logging", "monitor", "monitoring", "status", "health", "jenkins", "ci", "cd", "build",
  "git", "gitlab", "github", "bitbucket", "svn", "jira", "confluence", "wiki", "docs", "doc", "help", "support", "kb",
  "mail", "email", "webmail", "smtp", "imap", "pop", "mx", "autodiscover", "exchange", "owa", "ns1", "ns2", "dns",
  "ldap", "ad", "sso", "auth", "login", "oauth", "id", "identity", "accounts", "account", "billing", "pay", "payments",
  "checkout", "shop", "store", "ecommerce", "crm", "erp", "hr", "finance", "sales", "marketing", "blog", "news",
  "forum", "community", "chat", "slack", "teams", "meet", "zoom", "video", "stream", "live", "events", "partners",
  "affiliate", "ads", "analytics", "tracking", "pixel", "proxy", "proxy1", "proxy2", "socks", "ssh", "ftp", "sftp",
  "telnet", "vnc", "rdp", "print", "printer", "scanner", "camera", "cctv", "iot", "devices", "ci-1", "node1", "node2",
  "k8s", "kubernetes", "docker", "registry", "harbor", "nexus", "artifactory", "repo", "packages", "npm", "pypi",
  "maven", "cache", "session", "sessions", "cookie", "cookies", "graphql", "ws", "websocket", "socket", "mqtt",
  "rabbitmq", "kafka", "zookeeper", "consul", "vault", "secrets", "config", "configs", "staging2", "dev2", "test2",
  "uat2", "qa2", "origin", "edge", "lb", "loadbalancer", "haproxy", "nginx", "apache", "tomcat", "jboss", "weblogic",
  "websphere", "phpmyadmin", "pma", "adminer", "pgadmin", "phppgadmin", "cpanel", "whm", "plesk", "directadmin",
  "webdisk", "webmail2", "cp", "autoconfig", "mta-sts", "dmarc", "spf", "dkim", "selector1", "selector2",
];

function generatePermutations(baseSub, domain, maxCandidates) {
  const out = new Set();
  const add = (label) => {
    const fqdn = label ? `${label}.${domain}` : domain;
    if (fqdn.length <= 253 && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(fqdn)) out.add(fqdn);
  };
  if (!baseSub) {
    for (const w of PERM_WORDS) add(w);
    for (const w of ["dev", "stage", "api", "admin", "test", "portal", "app", "beta"]) for (const n of [1, 2, 3, "-dev", "-staging", "-prod", "-test"]) add(`${w}${n}`);
    return Array.from(out).slice(0, maxCandidates);
  }
  const parts = baseSub.split(".");
  const first = parts[0];
  // prefix word
  for (const w of PERM_WORDS) {
    add(`${w}.${baseSub}`);
    add(`${w}-${baseSub}`);
    add(`${w}${baseSub.replace(/\./g, "-")}`);
    add(`${baseSub}-${w}`);
  }
  // replace last token / first token with a word
  if (parts.length > 1) {
    for (const w of PERM_WORDS) {
      add([...parts.slice(0, -1), w].join("."));
      add([w, ...parts.slice(1)].join("."));
    }
  }
  // numeric and environment suffixes on the base
  for (const s of ["1", "2", "3", "01", "02", "dev", "stage", "staging", "prod", "test", "qa", "uat", "new", "old", "backup", "bak", "v2", "internal"]) {
    add(`${baseSub}${s}`);
    add(`${baseSub}-${s}`);
    add(`${baseSub}.${s}`);
  }
  return Array.from(out).slice(0, maxCandidates);
}

async function resolveOne(host) {
  const out = { host };
  const [a, aaaa, cname] = await Promise.allSettled([dns.resolve4(host), dns.resolve6(host), dns.resolveCname(host)]);
  if (a.status === "fulfilled" && a.value.length) out.a = a.value;
  if (aaaa.status === "fulfilled" && aaaa.value.length) out.aaaa = aaaa.value;
  if (cname.status === "fulfilled" && cname.value.length) out.cname = cname.value;
  return out.a || out.aaaa || out.cname ? out : null;
}

async function pool(items, concurrency, fn) {
  const results = [];
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const i = idx++;
      try {
        const r = await fn(items[i]);
        if (r) results.push(r);
      } catch { /* skip */ }
    }
  });
  await Promise.all(workers);
  return results;
}

defineTool({
  id: "subdomain_permutation",
  label: "Subdomain permutation & DNS brute",
  group: "intel",
  brief: "Generate altdns-style subdomain permutations from known subdomains (prefix/suffix/env/numeric mutations), optionally pull CT seeds, resolve all via DNS.",
  description:
    "Discover hidden subdomains by mutating known ones. Seeds come from the `subdomains` argument (comma separated) and optionally certificate transparency (crt.sh, use_ct default true when no seeds given). Generates permutations altdns-style: prefix/suffix words (dev, stage, prod, api, admin, internal, backup, legacy, ...), hyphenated/concatenated forms, token replacement, and numeric/environment suffixes. Resolves every candidate via DNS (A/AAAA/CNAME) with bounded concurrency and returns resolving hosts with records and which seed/rule produced them. If no seeds exist, brute-forces the ~250-word list against the apex. Use `max_candidates` to bound volume (default 400, max 2000).",
  parameters: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Apex domain, e.g. example.com" },
      subdomains: { type: "string", description: "Comma-separated known subdomains to mutate (e.g. 'api,dev.www')" },
      use_ct: { type: "boolean", description: "Pull seeds from crt.sh certificate transparency when subdomains is empty (default true)" },
      max_candidates: { type: "integer", description: "Max hostnames to resolve (default 400, max 2000)" },
      concurrency: { type: "integer", description: "Parallel DNS lookups (default 25, max 60)" },
      timeout_ms: { type: "integer", description: "Per-lookup timeout ms (default 4000, max 10000)" },
    },
    required: ["domain"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const domain = String(args.domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/^\*\./, "").replace(/\.$/, "");
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) throw new Error("domain must look like example.com");
    const maxCandidates = toInt(args.max_candidates, 400, 10, 2000);
    const concurrency = toInt(args.concurrency, 25, 3, 60);
    const timeoutMs = toInt(args.timeout_ms, 4000, 1000, 10000);
    let seeds = String(args.subdomains || "").split(/[,\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    // strip apex if given
    seeds = seeds.map((s) => (s.endsWith(`.${domain}`) ? s.slice(0, -(domain.length + 1)) : s)).filter(Boolean);
    let ctSeeds = [];
    let ctError;
    if (!seeds.length && args.use_ct !== false) {
      try {
        const r = await fetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { timeoutMs: 12000 });
        if (r.ok && Array.isArray(r.data)) {
          const set = new Set();
          for (const row of r.data) {
            for (const n of String(row.name_value || "").split(/\r?\n/)) {
              const h = n.trim().toLowerCase().replace(/^\*\./, "");
              if (h.endsWith(`.${domain}`)) set.add(h.slice(0, -(domain.length + 1)));
            }
          }
          ctSeeds = Array.from(set).slice(0, 40);
        }
      } catch (e) {
        ctError = e.message;
      }
      seeds = ctSeeds.slice(0, 8);
    }
    // Build candidate list with source tracking (cap seeds to keep candidate budget diverse)
    const candidateMap = new Map();
    const addCand = (fqdn, rule, seed) => {
      if (!fqdn.endsWith(`.${domain}`) && fqdn !== domain) return;
      if (!candidateMap.has(fqdn)) candidateMap.set(fqdn, { rule, seed });
    };
    if (!seeds.length) {
      for (const fqdn of generatePermutations("", domain, maxCandidates)) addCand(fqdn, "wordlist", "(apex)");
    } else {
      const perSeedBudget = Math.max(20, Math.floor(maxCandidates / seeds.length));
      for (const seed of seeds.slice(0, 12)) {
        for (const fqdn of generatePermutations(seed, domain, perSeedBudget)) {
          if (!candidateMap.has(fqdn)) addCand(fqdn, fqdn.includes(seed) ? "mutation" : "token-replace", seed);
          if (candidateMap.size >= maxCandidates) break;
        }
        if (candidateMap.size >= maxCandidates) break;
      }
      // always test the seed hosts themselves
      for (const seed of seeds.slice(0, 60)) addCand(`${seed}.${domain}`, "seed", seed);
    }
    const candidates = Array.from(candidateMap.keys()).slice(0, maxCandidates);
    const resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
    const resolveWith = async (host) => {
      const run = (fn) => Promise.race([fn(), new Promise((_, rej) => setTimeout(() => rej(new Error("dns timeout")), timeoutMs))]);
      const out = { host, rule: candidateMap.get(host)?.rule, seed: candidateMap.get(host)?.seed };
      const [a, aaaa, cname] = await Promise.allSettled([run(() => resolver.resolve4(host)), run(() => resolver.resolve6(host)), run(() => resolver.resolveCname(host))]);
      if (a.status === "fulfilled" && a.value.length) out.a = a.value;
      if (aaaa.status === "fulfilled" && aaaa.value.length) out.aaaa = aaaa.value;
      if (cname.status === "fulfilled" && cname.value.length) out.cname = cname.value;
      return out.a || out.aaaa || out.cname ? out : null;
    };
    const started = Date.now();
    const found = await pool(candidates, concurrency, resolveWith);
    // reverse DNS for found A records
    const withPtr = await Promise.all(found.map(async (f) => {
      if (!f.a?.length) return f;
      try { f.ptr = await Promise.race([dns.reverse(f.a[0]), new Promise((r) => setTimeout(() => r(null), 2000))]); } catch { /* noop */ }
      return f;
    }));
    withPtr.sort((a, b) => a.host.localeCompare(b.host));
    return {
      domain,
      seeds,
      ct_seeds: ctSeeds.slice(0, 60),
      ct_error: ctError,
      candidates_tested: candidates.length,
      resolved_count: withPtr.length,
      resolved: withPtr,
      elapsed_ms: Date.now() - started,
      method: seeds.length ? "permutation of known/CT subdomains" : "wordlist brute-force (no seeds found)",
    };
  },
});
