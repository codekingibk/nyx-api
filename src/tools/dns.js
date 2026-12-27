import dns from "node:dns/promises";
import net from "node:net";
import { defineTool } from "../registry.js";
import { axfrQuery, DNS_TYPE_CODES } from "../lib/dns-wire.js";
import { SUBDOMAINS } from "../lib/wordlists.js";
import { cleanDomain, cleanHost, errMessage, isIp, isIpv4, runPool, toInt, truncate, unique } from "../lib/util.js";

const DNS_ERROR_STATUS = {
  ENOTFOUND: "NXDOMAIN",
  ENODATA: "NODATA",
  ESERVFAIL: "SERVFAIL",
  EREFUSED: "REFUSED",
  ETIMEOUT: "TIMEOUT",
  ECONNREFUSED: "CONNREFUSED",
};

function reverseName(ip) {
  if (isIpv4(ip)) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  if (net.isIPv6(ip)) {
    const full = expandIpv6(ip);
    return full.split("").reverse().join(".") + ".ip6.arpa";
  }
  throw new Error("not an IP address");
}

function expandIpv6(ip) {
  const [head, tail] = ip.split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const missing = 8 - headParts.length - tailParts.length;
  const parts = [...headParts, ...Array(Math.max(0, missing)).fill("0"), ...tailParts];
  return parts.map((p) => p.padStart(4, "0")).join("");
}

async function resolveType(name, type) {
  switch (type) {
    case "A":
      return (await dns.resolve4(name, { ttl: true })).map((r) => ({ type: "A", data: r.address, ttl: r.ttl }));
    case "AAAA":
      return (await dns.resolve6(name, { ttl: true })).map((r) => ({ type: "AAAA", data: r.address, ttl: r.ttl }));
    case "CNAME":
      return (await dns.resolveCname(name)).map((d) => ({ type: "CNAME", data: d }));
    case "MX":
      return (await dns.resolveMx(name)).map((r) => ({ type: "MX", data: `${r.priority} ${r.exchange}` }));
    case "NS":
      return (await dns.resolveNs(name)).map((d) => ({ type: "NS", data: d }));
    case "TXT":
      return (await dns.resolveTxt(name)).map((chunks) => ({ type: "TXT", data: chunks.join("") }));
    case "SOA": {
      const r = await dns.resolveSoa(name);
      return [{ type: "SOA", data: `${r.nsname} ${r.hostmaster} ${r.serial} ${r.refresh} ${r.retry} ${r.expire} ${r.minttl}` }];
    }
    case "CAA":
      return (await dns.resolveCaa(name)).map((r) => ({
        type: "CAA",
        data: `${r.critical} ${r.issue || r.issuewild || r.iodef || ""}`.trim(),
      }));
    case "SRV":
      return (await dns.resolveSrv(name)).map((r) => ({
        type: "SRV",
        data: `${r.priority} ${r.weight} ${r.port} ${r.name}`,
      }));
    case "PTR":
      return (await dns.resolvePtr(name)).map((d) => ({ type: "PTR", data: d }));
    case "NAPTR":
      return (await dns.resolveNaptr?.(name))?.map((r) => ({
        type: "NAPTR",
        data: `${r.order} ${r.preference} "${r.flags}" "${r.service}" "${r.regexp}" ${r.replacement}`,
      })) || [];
    case "TLSA":
      return (await dns.resolveTlsa?.(name))?.map((r) => ({ type: "TLSA", data: JSON.stringify(r) })) || [];
    default:
      throw new Error(`unsupported record type: ${type}`);
  }
}

defineTool({
  id: "dns_lookup",
  label: "DNS lookup",
  group: "recon",
  brief: "Resolve A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR, NAPTR or ANY records for a domain or IP.",
  description:
    "Resolve real DNS records using the system resolver. Supports A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR, NAPTR, TLSA, and ANY. For PTR pass an IPv4/IPv6 address directly. Returns records with TTLs and the DNS status.",
  parameters: {
    type: "object",
    properties: {
      name: { type: "string", description: "Domain name or IP address" },
      type: {
        type: "string",
        enum: ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR", "NAPTR", "TLSA", "ANY"],
        description: "Record type (default A)",
      },
    },
    required: ["name"],
  },
  async execute(args) {
    const raw = String(args.name || "").trim();
    if (!raw) throw new Error("name is required");
    const type = String(args.type || "A").toUpperCase();
    let target = raw;
    if (type === "PTR" && isIp(raw)) target = reverseName(raw);
    if (type === "ANY") {
      const types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"];
      const results = await Promise.allSettled(types.map((t) => resolveType(target, t)));
      const records = [];
      const errors = [];
      results.forEach((r, i) => {
        if (r.status === "fulfilled") records.push(...r.value);
        else if (r.reason?.code !== "ENODATA" && r.reason?.code !== "ENOTFOUND") {
          errors.push(`${types[i]}: ${r.reason?.code || errMessage(r.reason)}`);
        }
      });
      return {
        query: raw,
        queried_name: target,
        type: "ANY",
        status: records.length ? "NOERROR" : results.some((r) => r.status === "rejected" && r.reason?.code === "ENOTFOUND") ? "NXDOMAIN" : "NODATA",
        records,
        errors: errors.length ? errors : undefined,
      };
    }
    try {
      const records = await resolveType(target, type);
      return { query: raw, queried_name: target, type, status: "NOERROR", records };
    } catch (e) {
      const status = DNS_ERROR_STATUS[e.code] || e.code || "ERROR";
      if (status === "NXDOMAIN" || status === "NODATA") {
        return { query: raw, queried_name: target, type, status, records: [], detail: errMessage(e) };
      }
      throw new Error(`DNS ${type} lookup for ${target} failed: ${status} (${errMessage(e)})`);
    }
  },
});

defineTool({
  id: "reverse_dns",
  label: "Reverse DNS",
  group: "recon",
  brief: "PTR lookups for an IP list or CIDR range (up to 256 addresses).",
  description: "Resolve PTR records for one IP, several IPs, or an IPv4 CIDR range (max /24 = 256 addresses). Returns hostnames per address.",
  parameters: {
    type: "object",
    properties: {
      targets: { type: "string", description: "Comma/space separated IPs or an IPv4 CIDR like 8.8.8.0/24" },
      limit: { type: "integer", description: "Max addresses to query (default 256, max 256)" },
    },
    required: ["targets"],
  },
  async execute(args) {
    const raw = String(args.targets || "").trim();
    if (!raw) throw new Error("targets is required");
    const limit = toInt(args.limit, 256, 1, 256);
    const ips = [];
    for (const part of raw.split(/[\s,;]+/).filter(Boolean)) {
      if (part.includes("/")) {
        const [base, bitsStr] = part.split("/");
        const bits = Number(bitsStr);
        if (!isIpv4(base) || !Number.isInteger(bits) || bits < 24 || bits > 32) {
          throw new Error(`CIDR must be IPv4 with prefix /24 to /32: ${part}`);
        }
        const baseNum = base.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
        const count = 2 ** (32 - bits);
        for (let i = 0; i < count && ips.length < limit; i++) {
          const n = (baseNum + i) >>> 0;
          ips.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
        }
      } else if (isIp(part)) {
        if (ips.length < limit) ips.push(part);
      } else {
        throw new Error(`invalid IP or CIDR: ${part}`);
      }
    }
    if (!ips.length) throw new Error("no valid IP addresses supplied");
    const results = await runPool(ips, 30, async (ip) => {
      try {
        const names = await dns.reverse(ip);
        return { ip, names };
      } catch (e) {
        return { ip, names: [], error: e.code || errMessage(e) };
      }
    });
    const rows = results.map((r) => r.value).filter(Boolean);
    return {
      queried: rows.length,
      resolved: rows.filter((r) => r.names.length).length,
      results: rows.filter((r) => r.names.length),
      unanswered: rows.filter((r) => !r.names.length).length,
    };
  },
});

defineTool({
  id: "dns_bruteforce",
  label: "Subdomain brute-force",
  group: "recon",
  brief: "Brute-force subdomains with a built-in wordlist (or custom) via real DNS lookups.",
  description:
    "Discover subdomains by resolving common hostnames against a domain with a built-in ~380-entry wordlist or a custom wordlist. Returns hostnames that resolve to A/AAAA/CNAME records.",
  parameters: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Root domain, e.g. example.com" },
      wordlist: { type: "string", description: "Optional custom subdomain labels (comma or newline separated)" },
      concurrency: { type: "integer", description: "Parallel lookups (default 40, max 80)" },
      max_words: { type: "integer", description: "Max labels to test (default 400)" },
    },
    required: ["domain"],
  },
  timeoutMs: 120000,
  async execute(args) {
    const domain = cleanDomain(args.domain);
    if (!domain) throw new Error("domain is required");
    const custom = typeof args.wordlist === "string"
      ? args.wordlist.split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean)
      : [];
    const maxWords = toInt(args.max_words, 400, 1, 2000);
    const words = unique([...custom, ...SUBDOMAINS]).slice(0, maxWords);
    const concurrency = toInt(args.concurrency, 40, 1, 80);
    const lookups = [];
    const probe = async (label) => {
      const host = label.includes(".") ? label : `${label}.${domain}`;
      const a = dns.resolve4(host).catch(() => []);
      const aaaa = dns.resolve6(host).catch(() => []);
      const cname = dns.resolveCname(host).catch(() => []);
      const timeout = new Promise((resolve) => setTimeout(() => resolve([]), 3500));
      const [v4, v6, cn] = await Promise.all([Promise.race([a, timeout]), Promise.race([aaaa, timeout]), Promise.race([cname, timeout])]);
      if (v4.length || v6.length || cn.length) {
        lookups.push({ hostname: host, ipv4: v4, ipv6: v6, cname: cn });
      }
      return null;
    };
    await runPool(words, concurrency, probe);
    lookups.sort((a, b) => a.hostname.localeCompare(b.hostname));
    return {
      domain,
      tested: words.length,
      found_count: lookups.length,
      found: lookups,
    };
  },
});

defineTool({
  id: "dns_zone_transfer",
  label: "DNS zone transfer (AXFR)",
  group: "recon",
  brief: "Attempt AXFR against the domain's nameservers over TCP/53 and dump any leaked zone records.",
  description:
    "Look up the domain's NS records, resolve each nameserver, and send a real DNS AXFR query over TCP/53. Reports whether any nameserver allows the transfer and returns the leaked records.",
  parameters: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Domain to test, e.g. example.com" },
    },
    required: ["domain"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const domain = cleanDomain(args.domain);
    if (!domain) throw new Error("domain is required");
    let nsList;
    try {
      nsList = await dns.resolveNs(domain);
    } catch (e) {
      throw new Error(`NS lookup for ${domain} failed: ${errMessage(e)}`);
    }
    const results = await runPool(nsList, 6, async (ns) => {
      let ips = [];
      try {
        ips = await dns.resolve4(ns);
      } catch {
        try {
          ips = await dns.resolve6(ns);
        } catch {
          ips = [];
        }
      }
      if (!ips.length) return { nameserver: ns, error: "nameserver has no A/AAAA record" };
      try {
        const res = await axfrQuery(ips[0], domain, 10000);
        const moved = res.rcode === 0 && res.records.length > 0;
        return {
          nameserver: ns,
          ip: ips[0],
          rcode: res.rcode,
          transferred: moved,
          record_count: res.records.length,
          records: moved ? res.records.slice(0, 600).map((r) => `${r.name} ${r.ttl} IN ${r.type} ${r.data}`) : undefined,
          error: res.error,
        };
      } catch (e) {
        return { nameserver: ns, ip: ips[0], transferred: false, error: errMessage(e) };
      }
    });
    const rows = results.map((r) => r.value).filter(Boolean);
    return {
      domain,
      nameservers: nsList,
      vulnerable: rows.some((r) => r.transferred),
      results: rows,
    };
  },
});
