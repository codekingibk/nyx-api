import dns from "node:dns/promises";
import { defineTool } from "../registry.js";
import { fetchJson, httpRequest, bodyPreview, DEFAULT_UA } from "../lib/http.js";
import { cleanDomain, cleanHost, errMessage, isIp, isIpv4, truncate, unique, runPool, toInt } from "../lib/util.js";

/* ------------------------------- CVE lookup ------------------------------ */

function cvssFromNvd(vuln) {
  const metrics = vuln.metrics || {};
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const arr = metrics[key];
    if (Array.isArray(arr) && arr.length) {
      const m = arr[0];
      const d = m.cvssData || {};
      return {
        version: key.replace("cvssMetricV", "").replace(/(\d)(\d)/, "$1.$2"),
        score: d.baseScore ?? null,
        severity: d.baseSeverity || m.baseSeverity || null,
        vector: d.vectorString || null,
        source: m.source || null,
        exploitability: m.exploitabilityScore ?? null,
        impact: m.impactScore ?? null,
      };
    }
  }
  return null;
}

function parseNvdVuln(vuln) {
  const cve = vuln.cve || vuln;
  const desc = (cve.descriptions || []).find((d) => d.lang === "en")?.value || (cve.descriptions || [])[0]?.value || "";
  const weaknesses = [];
  for (const w of cve.weaknesses || []) {
    for (const d of w.description || []) {
      if (d.value && !weaknesses.includes(d.value)) weaknesses.push(d.value);
    }
  }
  const cpes = [];
  for (const conf of cve.configurations || []) {
    for (const node of conf.nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (m.criteria && !m.vulnerable === false) cpes.push(m.criteria);
        else if (m.criteria) cpes.push(m.criteria);
      }
    }
  }
  const refs = (cve.references || []).map((r) => ({ url: r.url, source: r.source, tags: r.tags || [] }));
  return {
    id: cve.id,
    source: "NVD",
    description: desc,
    published: cve.published,
    modified: cve.lastModified,
    status: cve.vulnStatus,
    cvss: cvssFromNvd(cve),
    weaknesses,
    cpes: unique(cpes).slice(0, 30),
    references: refs.slice(0, 20),
    exploit_refs: refs.filter((r) => (r.tags || []).some((t) => /exploit/i.test(t)) || /exploit-db|packetstorm|metasploit|github\.com/i.test(r.url)).slice(0, 10),
  };
}

function parseMitreCve(body) {
  const cve = body?.containers?.cna || {};
  const desc = (cve.descriptions || []).find((d) => d.lang === "en")?.value || (cve.descriptions || [])[0]?.value || "";
  const metric = (cve.metrics || []).find((m) => m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0 || m.cvssV2_0) || {};
  const cvssData = metric.cvssV3_1 || metric.cvssV3_0 || metric.cvssV4_0 || metric.cvssV2_0 || null;
  const products = [];
  for (const p of cve.affected || []) {
    for (const v of p.versions || []) products.push(`${p.vendor || ""} ${p.product || ""} ${v.version || ""} ${v.status || ""}`.trim());
    if (!(p.versions || []).length) products.push(`${p.vendor || ""} ${p.product || ""}`.trim());
  }
  const refs = (cve.references || []).map((r) => r.url).filter(Boolean);
  return {
    id: body?.cveMetadata?.cveId,
    source: "MITRE CVE Services",
    description: desc,
    published: body?.cveMetadata?.datePublished,
    modified: body?.cveMetadata?.dateUpdated,
    status: body?.cveMetadata?.state,
    cvss: cvssData ? { version: cvssData.version, score: cvssData.baseScore, severity: cvssData.baseSeverity, vector: cvssData.vectorString } : null,
    weaknesses: [],
    affected_products: unique(products).slice(0, 30),
    references: refs.slice(0, 20).map((url) => ({ url })),
  };
}

defineTool({
  id: "cve_lookup",
  label: "CVE lookup",
  group: "intel",
  brief: "Look up CVEs by ID or keyword via NVD 2.0 with MITRE CVE Services fallback: CVSS, CWE, CPEs, refs.",
  description:
    "Query the NVD 2.0 API for a specific CVE ID or search by keyword/product (e.g. 'apache 2.4.49', 'Fortinet SSL VPN'). Falls back to the MITRE CVE Services API for exact CVE IDs. Returns descriptions, CVSS scores/vectors, CWE weaknesses, affected CPEs, exploit-tagged references and patch links.",
  parameters: {
    type: "object",
    properties: {
      cve: { type: "string", description: "Exact CVE ID, e.g. CVE-2024-3400" },
      query: { type: "string", description: "Keyword/product search when no CVE ID is given" },
      limit: { type: "integer", description: "Max results for keyword search (default 5, max 20)" },
    },
  },
  timeoutMs: 45000,
  async execute(args) {
    const cveId = String(args.cve || "").trim().toUpperCase();
    const query = String(args.query || "").trim();
    const limit = toInt(args.limit, 5, 1, 20);
    if (!cveId && !query) throw new Error("cve or query is required");
    const isId = /^CVE-\d{4}-\d{4,}$/i.test(cveId);
    let nvdError = "";
    try {
      const params = new URLSearchParams();
      if (isId) params.set("cveId", cveId);
      else params.set("keywordSearch", cveId || query);
      params.set("resultsPerPage", String(isId ? 1 : limit));
      const res = await fetchJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?${params}`, {
        timeoutMs: 25000,
        headers: { Accept: "application/json" },
      });
      if (res.ok && res.data?.vulnerabilities) {
        return {
          source: "NVD 2.0",
          query: isId ? cveId : cveId || query,
          total_results: res.data.totalResults ?? res.data.vulnerabilities.length,
          results: res.data.vulnerabilities.slice(0, limit).map(parseNvdVuln),
        };
      }
      nvdError = `NVD HTTP ${res.status}`;
    } catch (e) {
      nvdError = errMessage(e);
    }
    if (isId) {
      const res = await fetchJson(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`, { timeoutMs: 20000 });
      if (res.ok && res.data?.cveMetadata) {
        return { query: cveId, total_results: 1, results: [parseMitreCve(res.data)], nvd_error: nvdError };
      }
      throw new Error(`CVE lookup failed (NVD: ${nvdError}; MITRE: HTTP ${res.status})`);
    }
    const circl = await fetchJson(`https://cve.circl.lu/api/search/${encodeURIComponent(query)}`, { timeoutMs: 20000 }).catch((e) => ({ ok: false, status: 0, error: errMessage(e) }));
    if (circl.ok && circl.data) {
      const items = Array.isArray(circl.data) ? circl.data : Array.isArray(circl.data.results) ? circl.data.results : [];
      if (items.length) {
        return {
          source: "CIRCL CVE Search",
          query,
          total_results: items.length,
          nvd_error: nvdError,
          results: items.slice(0, limit).map((d) => ({
            id: d.id || d.cve,
            source: "CIRCL",
            description: d.summary || d.description || "",
            published: d.Published || d.published,
            modified: d.Modified || d.modified,
            cvss: d.cvss != null ? { score: d.cvss } : null,
            weaknesses: d.cwe ? [d.cwe] : [],
            references: (d.references || []).slice(0, 12).map((url) => ({ url })),
          })),
        };
      }
    }
    throw new Error(`CVE keyword search failed: NVD ${nvdError}; CIRCL HTTP ${circl.status}`);
  },
});

/* ------------------------------ exploit search --------------------------- */

defineTool({
  id: "exploit_search",
  label: "Exploit & PoC search",
  group: "intel",
  brief: "Find public exploits/PoCs: GitHub repository search plus exploit-tagged NVD references for CVEs.",
  description:
    "Search GitHub repositories for proof-of-concept exploits matching a CVE ID or product/version keywords (sorted by stars), and for CVE queries also pull exploit-tagged references from NVD/MITRE. Returns repo URLs, stars, descriptions, languages and last update dates plus reference links.",
  parameters: {
    type: "object",
    properties: {
      query: { type: "string", description: "CVE ID or product/version keywords, e.g. 'CVE-2024-3400' or 'apache 2.4.49 exploit'" },
      limit: { type: "integer", description: "Max GitHub repos (default 10, max 30)" },
    },
    required: ["query"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const query = String(args.query || "").trim();
    if (!query) throw new Error("query is required");
    const limit = toInt(args.limit, 10, 1, 30);
    const isCve = /^CVE-\d{4}-\d{4,}$/i.test(query);
    const ghQuery = isCve ? `${query.toUpperCase()} exploit OR poc OR vulnerability` : /exploit|poc/i.test(query) ? query : `${query} exploit`;
    const [gh, refs] = await Promise.all([
      fetchJson(`https://api.github.com/search/repositories?q=${encodeURIComponent(ghQuery)}&sort=stars&order=desc&per_page=${limit}`, {
        timeoutMs: 25000,
        headers: { Accept: "application/vnd.github+json" },
      }).catch((e) => ({ ok: false, status: 0, error: errMessage(e) })),
      isCve
        ? (async () => {
            try {
              const r = await fetchJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(query.toUpperCase())}`, { timeoutMs: 20000 });
              const cve = r.data?.vulnerabilities?.[0]?.cve;
              return (cve?.references || [])
                .filter((x) => (x.tags || []).some((t) => /exploit/i.test(t)) || /exploit-db|packetstorm|metasploit|github\.com|githubusercontent/i.test(x.url))
                .map((x) => ({ url: x.url, tags: x.tags || [] }));
            } catch {
              return [];
            }
          })()
        : Promise.resolve([]),
    ]);
    const repos = Array.isArray(gh.data?.items)
      ? gh.data.items.map((r) => ({
          full_name: r.full_name,
          url: r.html_url,
          description: r.description,
          stars: r.stargazers_count,
          forks: r.forks_count,
          language: r.language,
          topics: (r.topics || []).slice(0, 8),
          updated_at: r.updated_at,
          archived: r.archived,
        }))
      : [];
    if (!gh.ok && !repos.length && !refs.length) {
      throw new Error(`GitHub search failed: HTTP ${gh.status} ${gh.data?.message || gh.error || ""}`.trim());
    }
    return {
      query,
      github_query: ghQuery,
      github_total: gh.data?.total_count ?? repos.length,
      github_error: gh.ok ? undefined : `HTTP ${gh.status} ${gh.data?.message || gh.error || ""}`.trim(),
      repositories: repos,
      reference_links: refs,
    };
  },
});

/* --------------------------------- ip intel ------------------------------ */

function ipClass(ip) {
  if (isIpv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a === 127 || (a === 169 && b === 254) || a === 0) return "private";
    if (a === 100 && b >= 64 && b <= 127) return "carrier-grade NAT";
    if (a >= 224) return "multicast/reserved";
  }
  if (isIp(ip)) return "public";
  return "invalid";
}

defineTool({
  id: "ip_intel",
  label: "IP intelligence",
  group: "intel",
  brief: "Geo/ASN/ISP/reverse-DNS/threat flags for an IP via ip-api.com, ipwho.is fallback and PTR.",
  description:
    "Look up an IP address's geolocation (country, region, city, coordinates), ASN, ISP/org, timezone, hosting/proxy/mobile flags, reverse DNS PTR and a fallback provider. Handles private IPs explicitly. Uses free ip-api.com and ipwho.is APIs with no key.",
  parameters: {
    type: "object",
    properties: { ip: { type: "string", description: "IPv4 or IPv6 address" } },
    required: ["ip"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const ip = cleanHost(args.ip);
    if (!isIp(ip)) throw new Error("a valid IPv4 or IPv6 address is required");
    if (ipClass(ip) !== "public") {
      return { ip, scope: ipClass(ip), note: "private/reserved address — no external geolocation or ASN" };
    }
    const ptr = dns.reverse(ip).catch(() => []);
    const fields = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query";
    const [primary, ptrNames] = await Promise.all([
      fetchJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${fields}`, { timeoutMs: 12000 }).catch((e) => ({ ok: false, error: errMessage(e) })),
      ptr,
    ]);
    const out = { ip, ptr: ptrNames };
    if (primary.ok && primary.data?.status === "success") {
      const d = primary.data;
      Object.assign(out, {
        source: "ip-api.com",
        country: d.country,
        country_code: d.countryCode,
        region: d.regionName,
        city: d.city,
        zip: d.zip,
        latitude: d.lat,
        longitude: d.lon,
        timezone: d.timezone,
        isp: d.isp,
        org: d.org,
        asn: d.as,
        as_name: d.asname,
        flags: { mobile: !!d.mobile, proxy_or_vpn: !!d.proxy, hosting_or_datacenter: !!d.hosting },
      });
      return out;
    }
    const fb = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, { timeoutMs: 12000 });
    if (fb.ok && fb.data?.success) {
      const d = fb.data;
      Object.assign(out, {
        source: "ipwho.is",
        country: d.country,
        country_code: d.country_code,
        region: d.region,
        city: d.city,
        latitude: d.latitude,
        longitude: d.longitude,
        timezone: d.timezone?.id,
        isp: d.connection?.isp,
        org: d.connection?.org,
        asn: d.connection?.asn ? `AS${d.connection.asn}` : undefined,
        as_name: d.connection?.org,
        continent: d.continent,
        primary_error: primary.data?.message || primary.error,
      });
      return out;
    }
    throw new Error(`IP intel failed: ip-api ${primary.data?.message || primary.error || primary.status || "unknown"}; ipwho.is HTTP ${fb.status}`);
  },
});

/* -------------------------------- ASN lookup ----------------------------- */

function reverseIpv4ForCymru(ip) {
  return ip.split(".").reverse().join(".");
}

defineTool({
  id: "asn_lookup",
  label: "ASN lookup",
  group: "intel",
  brief: "Map an IP to its origin ASN via Team Cymru DNS, or inspect an ASN: holder, announced prefixes, RDAP.",
  description:
    "For an IP: query Team Cymru's origin.asn.cymru.com TXT records to find the origin ASN and BGP prefix, then enrich through RIPEstat and RDAP. For an ASN: return holder/type/announced status from RIPEstat, up to 100 announced IPv4/IPv6 prefixes, and ARIN RDAP autnum data.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "IPv4/IPv6 address or ASN (e.g. AS13335 or 13335)" },
      prefix_limit: { type: "integer", description: "Max prefixes to list for an ASN (default 60, max 200)" },
    },
    required: ["target"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const raw = String(args.target || "").trim();
    if (!raw) throw new Error("target is required");
    const prefixLimit = toInt(args.prefix_limit, 60, 1, 200);
    let asn = null;
    let origin = null;
    if (isIp(raw)) {
      if (!isIpv4(raw)) throw new Error("Team Cymru origin lookup supports IPv4; pass an ASN directly for IPv6 networks");
      try {
        const rows = await dns.resolveTxt(`${reverseIpv4ForCymru(raw)}.origin.asn.cymru.com`);
        const line = rows.map((r) => r.join("")).find((l) => l.includes("|"));
        if (line) {
          const parts = line.split("|").map((s) => s.trim());
          asn = Number(parts[0]);
          origin = { ip: raw, bgp_prefix: parts[1], country_code: parts[2], registry: parts[3], allocated: parts[4], raw: line };
        }
      } catch (e) {
        throw new Error(`Team Cymru origin lookup failed for ${raw}: ${errMessage(e)}`);
      }
      if (!asn) throw new Error(`no origin ASN found for ${raw}`);
    } else {
      const m = raw.match(/^(?:as)?(\d+)$/i);
      if (!m) throw new Error("target must be an IP address or ASN number");
      asn = Number(m[1]);
    }
    if (!asn || asn < 1 || asn > 4294967295) throw new Error("invalid ASN");
    const [overview, prefixes, rdap] = await Promise.all([
      fetchJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`, { timeoutMs: 18000 }).catch((e) => ({ ok: false, error: errMessage(e) })),
      fetchJson(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asn}`, { timeoutMs: 20000 }).catch((e) => ({ ok: false, error: errMessage(e) })),
      fetchJson(`https://rdap.arin.net/registry/autnum/${asn}`, { timeoutMs: 15000, headers: { Accept: "application/rdap+json" } }).catch((e) => ({ ok: false, error: errMessage(e) })),
    ]);
    const ov = overview.data?.data || {};
    const allPrefixes = prefixes.data?.data?.prefixes || [];
    const v4 = allPrefixes.filter((p) => !p.prefix.includes(":")).map((p) => p.prefix);
    const v6 = allPrefixes.filter((p) => p.prefix.includes(":")).map((p) => p.prefix);
    const entityName = rdap.data?.entities?.[0]?.vcardArray?.[1]?.find((x) => x[0] === "fn")?.[3];
    const asnRecords = [];
    try {
      const cymru = await dns.resolveTxt(`AS${asn}.asn.cymru.com`);
      for (const r of cymru) asnRecords.push(r.join(""));
    } catch { /* optional */ }
    return {
      asn: `AS${asn}`,
      origin,
      holder: ov.holder || entityName || undefined,
      announced: ov.announced ?? undefined,
      type: ov.type || undefined,
      country_code: ov.resource?.split("-")[0] && rdap.data?.country ? rdap.data.country : rdap.data?.country || undefined,
      rdap_name: rdap.data?.name || entityName || undefined,
      rdap_handle: rdap.data?.handle || undefined,
      cymru: asnRecords[0] || undefined,
      prefix_count: allPrefixes.length,
      prefixes: [...v4, ...v6].slice(0, prefixLimit),
      prefixes_truncated: allPrefixes.length > prefixLimit,
      sources: {
        ripe_stat: overview.ok ? "ok" : overview.error || `HTTP ${overview.status}`,
        prefixes: prefixes.ok ? "ok" : prefixes.error || `HTTP ${prefixes.status}`,
        rdap: rdap.ok ? "ok" : rdap.error || `HTTP ${rdap.status}`,
      },
    };
  },
});

/* -------------------------------- web search ----------------------------- */

function decodeEntities(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&nbsp;/g, " ");
}

function stripTags(s) {
  return decodeEntities(String(s || "").replace(/<[^>]+>/g, "")).replace(/\s+/g, " ").trim();
}

function unwrapDdg(href) {
  let h = decodeEntities(href);
  if (h.startsWith("//")) h = "https:" + h;
  try {
    const u = new URL(h, "https://duckduckgo.com");
    const uddg = u.searchParams.get("uddg");
    if (uddg) return uddg;
    if (/duckduckgo\.com$/.test(u.hostname) && u.pathname.startsWith("/l/")) return uddg || h;
  } catch { /* noop */ }
  return h;
}

function parseDdgHtml(html, limit) {
  const results = [];
  const seen = new Set();
  const re = /<a[^>]+class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && results.length < limit) {
    const url = unwrapDdg(m[1]);
    if (!url || seen.has(url) || url.includes("duckduckgo.com/y.js")) continue;
    seen.add(url);
    const tail = html.slice(m.index + m[0].length, m.index + m[0].length + 2500);
    const snip = tail.match(/class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/(?:a|div|td)>/i)?.[1];
    results.push({ title: stripTags(m[2]), url, snippet: stripTags(snip || "") });
  }
  return results;
}

function parseDdgLite(html, limit) {
  const results = [];
  const seen = new Set();
  const re = /<a[^>]+class="result-link"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && results.length < limit) {
    const url = unwrapDdg(m[1]);
    if (!url || seen.has(url)) continue;
    seen.add(url);
    const tail = html.slice(m.index + m[0].length, m.index + m[0].length + 2000);
    const snip = tail.match(/class="result-snippet"[^>]*>([\s\S]*?)<\/td>/i)?.[1];
    results.push({ title: stripTags(m[2]), url, snippet: stripTags(snip || "") });
  }
  return results;
}

defineTool({
  id: "web_search",
  label: "Web search",
  group: "intel",
  brief: "Search the web via DuckDuckGo HTML/Lite; supports dorks (site:, filetype:, inurl:).",
  description:
    "Search the public web through DuckDuckGo's HTML and Lite endpoints. Returns ranked results with title, URL and snippet. Supports search operators/dorks such as site:, inurl:, filetype:, intitle:, and exact-phrase quotes.",
  parameters: {
    type: "object",
    properties: {
      query: { type: "string", description: "Search query, supports dorks" },
      limit: { type: "integer", description: "Max results (default 10, max 30)" },
    },
    required: ["query"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const query = String(args.query || "").trim();
    if (!query) throw new Error("query is required");
    const limit = toInt(args.limit, 10, 1, 30);
    let results = [];
    let source = "";
    let lastErr = "";
    try {
      const res = await httpRequest("https://html.duckduckgo.com/html/", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "User-Agent": DEFAULT_UA,
          Accept: "text/html,application/xhtml+xml",
          Referer: "https://html.duckduckgo.com/",
        },
        body: `q=${encodeURIComponent(query)}&kl=us-en`,
        timeoutMs: 22000,
        maxBytes: 1_200_000,
      });
      if (res.status === 200) {
        results = parseDdgHtml(res.body, limit);
        source = "duckduckgo-html";
      } else lastErr = `html HTTP ${res.status}`;
    } catch (e) {
      lastErr = errMessage(e);
    }
    if (!results.length) {
      try {
        const res = await httpRequest(`https://lite.duckduckgo.com/lite/?q=${encodeURIComponent(query)}`, {
          headers: { "User-Agent": DEFAULT_UA, Accept: "text/html" },
          timeoutMs: 22000,
          maxBytes: 1_200_000,
        });
        if (res.status === 200) {
          results = parseDdgLite(res.body, limit);
          if (results.length) source = "duckduckgo-lite";
          else if (/anomaly|captcha|challenge/i.test(res.body)) lastErr = "DuckDuckGo returned a bot challenge";
        } else lastErr = `${lastErr ? lastErr + "; " : ""}lite HTTP ${res.status}`;
      } catch (e) {
        lastErr = `${lastErr ? lastErr + "; " : ""}${errMessage(e)}`;
      }
    }
    if (!results.length) throw new Error(`web search returned no results (${lastErr || "empty response"})`);
    return { query, source, count: results.length, results };
  },
});

/* ------------------------------ username OSINT --------------------------- */

const USERNAME_SITES = [
  {
    site: "GitHub",
    url: (u) => `https://api.github.com/users/${u}`,
    check: (res) => {
      if (res.status !== 200) return false;
      const d = JSON.parse(res.body);
      return { display: d.name || d.login, extra: { repos: d.public_repos, followers: d.followers, created: d.created_at } };
    },
  },
  {
    site: "GitLab",
    url: (u) => `https://gitlab.com/api/v4/users?username=${u}`,
    check: (res) => {
      const d = JSON.parse(res.body);
      if (!Array.isArray(d) || !d.length) return false;
      return { display: d[0].name || d[0].username, extra: { id: d[0].id, web_url: d[0].web_url } };
    },
  },
  {
    site: "Hacker News",
    url: (u) => `https://hacker-news.firebaseio.com/v0/user/${u}.json`,
    check: (res) => {
      const d = JSON.parse(res.body);
      if (!d || !d.id) return false;
      return { display: d.id, extra: { karma: d.karma, created: d.created } };
    },
  },
  {
    site: "Keybase",
    url: (u) => `https://keybase.io/${u}`,
    check: (res) => res.status === 200 && !/doesn't exist|not found/i.test(bodyPreview(res.body, 3000)),
  },
  { site: "Reddit", url: (u) => `https://www.reddit.com/user/${u}/about.json`, check: (res) => res.status === 200 && parseReddit(res.body) },
  { site: "Instagram", url: (u) => `https://www.instagram.com/${u}/`, check: (res) => res.status === 200 && !/Page Not Found|isn't available/i.test(res.body) },
  { site: "TikTok", url: (u) => `https://www.tiktok.com/@${u}`, check: (res) => res.status === 200 && !/Couldn't find this account|couldn't find this account/i.test(res.body) },
  { site: "YouTube", url: (u) => `https://www.youtube.com/@${u}`, check: (res) => res.status === 200 && !/This page isn't available|404 Not Found/i.test(bodyPreview(res.body, 1500)) },
  { site: "Pinterest", url: (u) => `https://www.pinterest.com/${u}/`, check: (res) => res.status === 200 && !/Page not found|Sorry! We couldn't find/i.test(res.body) },
  { site: "Steam", url: (u) => `https://steamcommunity.com/id/${u}/?xml=1`, check: (res) => res.status === 200 && /<steamID64>\d+<\/steamID64>/.test(res.body), display: (body) => body.match(/<steamID><!\[CDATA\[(.*?)\]\]><\/steamID>/)?.[1] },
  { site: "Telegram", url: (u) => `https://t.me/${u}`, check: (res) => res.status === 200 && /tgme_page_title/.test(res.body), display: (body) => body.match(/tgme_page_title[^>]*>\s*(?:<[^>]+>\s*)*([^<]+)/)?.[1]?.trim() },
  { site: "npm", url: (u) => `https://registry.npmjs.org/-/user/org.couchdb.user:${u}`, check: (res) => res.status === 200 && !!JSON.parse(res.body)?.name },
  { site: "PyPI", url: (u) => `https://pypi.org/user/${u}/`, check: (res) => res.status === 200 && !/Page Not Found|404/i.test(bodyPreview(res.body, 500)) },
  { site: "Docker Hub", url: (u) => `https://hub.docker.com/v2/users/${u}/`, check: (res) => res.status === 200 && !!JSON.parse(res.body)?.username },
  { site: "Mastodon", url: (u) => `https://mastodon.social/@${u}`, check: (res) => res.status === 200 && !/not found|doesn't exist/i.test(bodyPreview(res.body, 1200)) },
  { site: "Dev.to", url: (u) => `https://dev.to/${u}`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1000)) },
  { site: "CodePen", url: (u) => `https://codepen.io/${u}`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1200)) },
  { site: "Replit", url: (u) => `https://replit.com/@${u}`, check: (res) => res.status === 200 && !/Page not found|doesn't exist/i.test(bodyPreview(res.body, 1200)) },
  { site: "Kaggle", url: (u) => `https://www.kaggle.com/${u}`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1200)) },
  { site: "SoundCloud", url: (u) => `https://soundcloud.com/${u}`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1000)) },
  { site: "Medium", url: (u) => `https://medium.com/@${u}`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1000)) },
  { site: "LeetCode", url: (u) => `https://leetcode.com/${u}/`, check: (res) => res.status === 200 && !/Page not found|404/i.test(bodyPreview(res.body, 1200)) },
];

function parseReddit(body) {
  try {
    const d = JSON.parse(body)?.data;
    if (!d || d.is_suspended) return false;
    return { display: d.name, extra: { link_karma: d.link_karma, comment_karma: d.comment_karma, created: d.created_utc } };
  } catch {
    return false;
  }
}

defineTool({
  id: "username_osint",
  label: "Username OSINT",
  group: "intel",
  brief: "Check a username across 22 sites (GitHub, GitLab, Reddit, Telegram, npm, Steam, etc.) with real requests.",
  description:
    "Probe 22 public platforms for a given username using each site's real profile/API endpoint. Verifies existence with status codes, JSON fields or profile markers instead of naive 200 checks. Returns found profiles with display name and extra metadata, plus not-found sites and errors.",
  parameters: {
    type: "object",
    properties: {
      username: { type: "string", description: "Username to search" },
      sites: { type: "string", description: "Optional comma-separated site names to limit the check" },
    },
    required: ["username"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const username = String(args.username || "").trim();
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(username)) throw new Error("username must be 1-64 chars of letters, digits, dot, underscore, hyphen");
    const filter = args.sites
      ? new Set(String(args.sites).split(/[,\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean))
      : null;
    const sites = USERNAME_SITES.filter((s) => !filter || filter.has(s.site.toLowerCase()));
    if (!sites.length) throw new Error("no matching sites in list");
    const results = await runPool(sites, 10, async (s) => {
      const url = s.url(encodeURIComponent(username));
      try {
        const res = await httpRequest(url, {
          timeoutMs: 12000,
          maxBytes: 200000,
          headers: { Accept: "application/json, text/html;q=0.9", "User-Agent": s.site === "GitHub" ? "nyx-agent" : DEFAULT_UA },
        });
        const verdict = s.check(res);
        if (!verdict) return { site: s.site, url, found: false, status: res.status };
        const extra = typeof verdict === "object" ? verdict : {};
        const display = extra.display || (s.display ? s.display(res.body) : undefined) || username;
        return { site: s.site, url, found: true, status: res.status, display, extra: extra.extra };
      } catch (e) {
        return { site: s.site, url, found: false, status: 0, error: errMessage(e) };
      }
    });
    const rows = results.map((r) => r.value).filter(Boolean);
    return {
      username,
      checked: rows.length,
      found_count: rows.filter((r) => r.found).length,
      found: rows.filter((r) => r.found),
      not_found: rows.filter((r) => !r.found && !r.error).map((r) => r.site),
      errors: rows.filter((r) => r.error).map((r) => ({ site: r.site, error: r.error })),
    };
  },
});

/* ------------------------------- github recon ---------------------------- */

function ghHeaders() {
  return { Accept: "application/vnd.github+json", "User-Agent": "nyx-agent" };
}

defineTool({
  id: "github_recon",
  label: "GitHub recon",
  group: "intel",
  brief: "Profile a GitHub user/org (repos, languages, stars, top projects) or deep-inspect a repository.",
  description:
    "Enumerate a GitHub user or organization via the GitHub REST API: profile metadata, public repos with stars/forks/languages, aggregated language breakdown, top repositories by stars and recent activity. Alternatively pass repo='owner/name' to inspect a single repository: metadata, languages, contributors, releases and branches.",
  parameters: {
    type: "object",
    properties: {
      username: { type: "string", description: "GitHub username or organization" },
      repo: { type: "string", description: "Optional repository 'owner/name' to inspect instead of a user" },
      limit: { type: "integer", description: "Max repos to list (default 30, max 100)" },
    },
  },
  timeoutMs: 45000,
  async execute(args) {
    const limit = toInt(args.limit, 30, 1, 100);
    const repo = String(args.repo || "").trim();
    if (repo) {
      if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error("repo must be 'owner/name'");
      const [info, langs, contribs, releases, branches] = await Promise.all([
        fetchJson(`https://api.github.com/repos/${repo}`, { headers: ghHeaders(), timeoutMs: 18000 }),
        fetchJson(`https://api.github.com/repos/${repo}/languages`, { headers: ghHeaders(), timeoutMs: 18000 }),
        fetchJson(`https://api.github.com/repos/${repo}/contributors?per_page=15`, { headers: ghHeaders(), timeoutMs: 18000 }),
        fetchJson(`https://api.github.com/repos/${repo}/releases?per_page=8`, { headers: ghHeaders(), timeoutMs: 18000 }),
        fetchJson(`https://api.github.com/repos/${repo}/branches?per_page=20`, { headers: ghHeaders(), timeoutMs: 18000 }),
      ]);
      if (!info.ok) throw new Error(`GitHub repo ${repo} returned HTTP ${info.status} ${info.data?.message || ""}`.trim());
      const d = info.data;
      return {
        repo: d.full_name,
        description: d.description,
        url: d.html_url,
        homepage: d.homepage || undefined,
        owner: { login: d.owner?.login, type: d.owner?.type },
        stars: d.stargazers_count,
        forks: d.forks_count,
        watchers: d.subscribers_count,
        open_issues: d.open_issues_count,
        language: d.language,
        languages: langs.ok ? langs.data : undefined,
        license: d.license?.spdx_id || d.license?.name,
        topics: d.topics || [],
        default_branch: d.default_branch,
        archived: d.archived,
        fork: d.fork,
        created_at: d.created_at,
        updated_at: d.updated_at,
        pushed_at: d.pushed_at,
        size_kb: d.size,
        branches: branches.ok && Array.isArray(branches.data) ? branches.data.map((b) => b.name) : undefined,
        recent_releases: releases.ok && Array.isArray(releases.data)
          ? releases.data.map((r) => ({ tag: r.tag_name, name: r.name, published_at: r.published_at, prerelease: r.prerelease }))
          : undefined,
        top_contributors: contribs.ok && Array.isArray(contribs.data)
          ? contribs.data.map((c) => ({ login: c.login, contributions: c.contributions }))
          : undefined,
      };
    }
    const username = String(args.username || "").trim().replace(/^@/, "");
    if (!/^[A-Za-z0-9-]{1,39}$/.test(username)) throw new Error("provide username or repo ('owner/name')");
    const userRes = await fetchJson(`https://api.github.com/users/${username}`, { headers: ghHeaders(), timeoutMs: 18000 });
    if (!userRes.ok) throw new Error(`GitHub user ${username} returned HTTP ${userRes.status} ${userRes.data?.message || ""}`.trim());
    const u = userRes.data;
    const reposRes = await fetchJson(`https://api.github.com/users/${username}/repos?per_page=100&sort=updated`, { headers: ghHeaders(), timeoutMs: 20000 });
    const repos = Array.isArray(reposRes.data) ? reposRes.data : [];
    const langs = {};
    let stars = 0;
    let forks = 0;
    for (const r of repos) {
      stars += r.stargazers_count || 0;
      forks += r.forks_count || 0;
      if (r.language) langs[r.language] = (langs[r.language] || 0) + 1;
    }
    return {
      login: u.login,
      name: u.name,
      type: u.type,
      company: u.company,
      blog: u.blog,
      location: u.location,
      bio: u.bio,
      twitter: u.twitter_username,
      public_repos: u.public_repos,
      public_gists: u.public_gists,
      followers: u.followers,
      following: u.following,
      created_at: u.created_at,
      updated_at: u.updated_at,
      html_url: u.html_url,
      total_stars: stars,
      total_forks: forks,
      languages: langs,
      repos: repos
        .slice()
        .sort((a, b) => (b.stargazers_count || 0) - (a.stargazers_count || 0))
        .slice(0, limit)
        .map((r) => ({
          name: r.name,
          url: r.html_url,
          description: r.description,
          stars: r.stargazers_count,
          forks: r.forks_count,
          language: r.language,
          topics: (r.topics || []).slice(0, 6),
          fork: r.fork,
          archived: r.archived,
          updated_at: r.updated_at,
          pushed_at: r.pushed_at,
        })),
      repos_fetched: repos.length,
      repos_truncated: repos.length >= 100,
    };
  },
});

/* ------------------------------- urlscan search -------------------------- */

defineTool({
  id: "urlscan_search",
  label: "urlscan.io search",
  group: "intel",
  brief: "Search public urlscan.io scans by domain, IP, hash, ASN or filename; returns pages, IPs, ASNs, countries.",
  description:
    "Search urlscan.io's public scan database. Accepts a bare domain/IP/hash (auto-qualified as domain:/ip:/hash:) or a raw urlscan query (e.g. 'domain:example.com AND page.asn:AS13335'). Returns scan IDs, timestamps, URLs, page IP/ASN/country/server and verdicts.",
  parameters: {
    type: "object",
    properties: {
      query: { type: "string", description: "Domain, IP, hash, or raw urlscan query" },
      size: { type: "integer", description: "Max results (default 20, max 100)" },
    },
    required: ["query"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const raw = String(args.query || "").trim();
    if (!raw) throw new Error("query is required");
    const size = toInt(args.size, 20, 1, 100);
    const q = /[a-z_]+:/i.test(raw) && /\b(domain|ip|hash|page\.|task\.|filename|asn|server|country|source):/i.test(raw)
      ? raw
      : isIp(raw)
        ? `ip:${raw}`
        : /^[a-f0-9]{32,64}$/i.test(raw)
          ? `hash:${raw}`
          : `domain:${cleanDomain(raw) || raw}`;
    const res = await fetchJson(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=${size}`, {
      timeoutMs: 22000,
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`urlscan.io returned HTTP ${res.status}${res.data?.message ? `: ${res.data.message}` : ""}`);
    }
    const d = res.data || {};
    return {
      query: q,
      total: d.total ?? 0,
      results: (d.results || []).slice(0, size).map((r) => ({
        scan_id: r.task?.uuid,
        time: r.task?.time,
        url: r.page?.url,
        domain: r.page?.domain,
        ip: r.page?.ip,
        asn: r.page?.asn,
        asn_name: r.page?.asnname,
        country: r.page?.country,
        server: r.page?.server,
        status: r.page?.status,
        mime_type: r.page?.mimeType,
        title: r.page?.title,
        result_url: r.result,
        screenshot: r.screenshot,
        malicious: r.verdicts?.overall?.malicious,
        score: r.verdicts?.overall?.score,
      })),
    };
  },
});

/* ------------------------------- Qasim toolkit --------------------------- */

const QASIM_BASE = "https://api.qasimdev.dpdns.org";
const QASIM_TOOL_ENGINES = {
  qwen: { path: "/api/openrouter/qwen", field: "result", model: "Qwen 2.5 Coder 32B" },
  groq: { path: "/api/groq/ai", field: "result", model: "GPT-OSS 120B (Groq)" },
  gemini: { path: "/api/gemini/flash", field: "response", model: "Gemini Flash" },
};

async function qasimRequest(path, params, timeoutMs = 30000) {
  const qs = new URLSearchParams({ apiKey: "qasim-dev" });
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== "") qs.set(k, String(v));
  }
  const url = `${QASIM_BASE}${path}?${qs.toString()}`;
  const res = await fetchJson(url, { timeoutMs, headers: { Accept: "application/json" } });
  let payload = res.data;
  if (!payload) {
    try { payload = JSON.parse(res.text); } catch { payload = null; }
  }
  if (payload?.success === false || !res.ok) {
    throw new Error(`QasimDev API error: ${payload?.error || truncate(res.text, 300) || `HTTP ${res.status}`}`);
  }
  return payload ?? { raw: truncate(res.text, 4000) };
}

defineTool({
  id: "qasim_api",
  label: "QasimDev toolkit",
  group: "intel",
  brief: "Free QasimDev API: secondary LLM (qwen/groq/gemini), translate, weather, url shorten.",
  description:
    "Call the free QasimDev API toolkit server-side: offload a prompt to another model (engine qwen=Qwen 2.5 Coder 32B, groq=GPT-OSS 120B, gemini=Gemini Flash), Google translate, city weather, or URL shortening. Use for translation, weather, or a second-opinion model.",
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["ai", "translate", "weather", "shorten"], description: "Operation" },
      prompt: { type: "string", description: "ai: prompt for the model" },
      engine: { type: "string", enum: ["qwen", "groq", "gemini"], description: "ai: engine (default qwen)" },
      text: { type: "string", description: "translate: text to translate" },
      to: { type: "string", description: "translate: target language code e.g. en, es, fr" },
      city: { type: "string", description: "weather: city name" },
      url: { type: "string", description: "shorten: URL to shorten" },
    },
    required: ["action"],
  },
  timeoutMs: 75000,
  async execute(args) {
    const action = String(args.action || "").trim().toLowerCase();
    const need = (name, v) => {
      const s = String(v ?? "").trim();
      if (!s) throw new Error(`${action}: '${name}' is required`);
      return s;
    };
    if (action === "ai") {
      const prompt = need("prompt", args.prompt);
      const engine = String(args.engine || "qwen").toLowerCase();
      const spec = QASIM_TOOL_ENGINES[engine];
      if (!spec) throw new Error(`unsupported engine '${engine}'. Use qwen, groq or gemini`);
      const payload = await qasimRequest(spec.path, { text: prompt }, 65000);
      const data = payload?.data || {};
      const response = data[spec.field] ?? data.result ?? data.response;
      return { engine, model: data.model || spec.model, prompt, response: response != null ? String(response) : JSON.stringify(data) };
    }
    if (action === "translate") {
      const text = need("text", args.text);
      const to = need("to", args.to);
      const payload = await qasimRequest("/api/translate/google", { text, to });
      return { action, ...(payload?.data || {}) };
    }
    if (action === "weather") {
      const city = need("city", args.city);
      const payload = await qasimRequest("/api/info/weather", { city });
      const r = payload?.data?.result || {};
      const cur = r.current_condition?.[0] || {};
      const area = r.nearest_area?.[0] || {};
      return {
        city,
        resolved_area: area.areaName?.[0]?.value,
        country: area.country?.[0]?.value,
        current: {
          temp_C: cur.temp_C,
          temp_F: cur.temp_F,
          feels_like_C: cur.FeelsLikeC,
          humidity: cur.humidity,
          weather: cur.weatherDesc?.[0]?.value?.trim(),
          wind_kmph: cur.windspeedKmph,
          wind_dir: cur.winddir16Point,
          visibility_km: cur.visibility,
          uv_index: cur.uvIndex,
        },
      };
    }
    if (action === "shorten") {
      const url = need("url", args.url);
      if (!/^https?:\/\//i.test(url)) throw new Error("shorten: 'url' must start with http:// or https://");
      const payload = await qasimRequest("/api/shortener/tiny", { url });
      return { action, ...(payload?.data || {}) };
    }
    throw new Error(`unsupported action '${action}'. Use one of: ai, translate, weather, shorten`);
  },
});
