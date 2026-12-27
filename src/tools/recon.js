import dns from "node:dns/promises";
import crypto from "node:crypto";
import tls from "node:tls";
import { defineTool } from "../registry.js";
import { DEFAULT_UA, fetchJson, fetchText, headerValue, httpRequest, bodyPreview } from "../lib/http.js";
import { tcpExchange, tlsPeerInfo } from "../lib/net.js";
import { cleanDomain, cleanHost, errMessage, normalizeUrl, runPool, toInt, truncate, unique } from "../lib/util.js";
import { TAKEOVER_FINGERPRINTS } from "../lib/wordlists.js";

/* --------------------------------- whois -------------------------------- */

async function whoisExchange(server, query) {
  return tcpExchange(server, 43, { send: `${query}\r\n`, readMs: 6000, connectMs: 7000, maxBytes: 65536, waitForClose: false });
}

function parseWhois(text) {
  const pick = (re) => {
    const m = text.match(re);
    return m ? m[1].trim() : undefined;
  };
  return {
    registrar: pick(/^\s*Registrar:\s*(.+)$/im),
    registrar_url: pick(/^\s*Registrar URL:\s*(.+)$/im),
    registrant_org: pick(/^\s*(?:Registrant Organization|OrgName|org-name|owner):\s*(.+)$/im),
    created: pick(/^\s*(?:Creation Date|Created On|created|registered):\s*(.+)$/im),
    updated: pick(/^\s*(?:Updated Date|Last Modified|last-modified|changed):\s*(.+)$/im),
    expires: pick(/^\s*(?:Registry Expiry Date|Expiration Date|Expiry date|expires|paid-till):\s*(.+)$/im),
    status: unique([...text.matchAll(/^\s*(?:Domain Status|Status):\s*(\S+)/gim)].map((m) => m[1])).slice(0, 8),
    name_servers: unique([...text.matchAll(/^\s*(?:Name Server|nserver):\s*(\S+)/gim)].map((m) => m[1].toLowerCase())).slice(0, 8),
  };
}

defineTool({
  id: "whois_lookup",
  label: "WHOIS",
  group: "recon",
  brief: "WHOIS over TCP/43 with IANA referral for domains and IPs; parsed registrar, dates, nameservers.",
  description:
    "Query WHOIS over raw TCP port 43, following the IANA referral to the authoritative registry. Works for domains and IP addresses. Returns parsed registrar/dates/nameservers plus the raw record.",
  parameters: {
    type: "object",
    properties: { target: { type: "string", description: "Domain name or IP address" } },
    required: ["target"],
  },
  async execute(args) {
    const target = cleanHost(args.target);
    if (!target) throw new Error("target is required");
    const first = await whoisExchange("whois.iana.org", target);
    if (!first.connected && !first.data) throw new Error(`IANA whois failed: ${first.error || "no response"}`);
    const referral = first.data.match(/^whois:\s*(\S+)/im)?.[1]?.trim();
    let server = "whois.iana.org";
    let text = first.data;
    if (referral && referral.toLowerCase() !== "whois.iana.org") {
      const second = await whoisExchange(referral, target);
      if (second.data) {
        server = referral;
        text = second.data;
      }
    }
    const clean = text.replace(/\r/g, "");
    return { target, server, parsed: parseWhois(clean), length: clean.length, raw: truncate(clean, 9000) };
  },
});

/* ---------------------------------- rdap -------------------------------- */

defineTool({
  id: "rdap_lookup",
  label: "RDAP lookup",
  group: "recon",
  brief: "Structured registration data via RDAP for domains, IPs and ASNs.",
  description:
    "Query RDAP (Registration Data Access Protocol) through rdap.org for a domain, IP address, or ASN. Returns registrar, status, events, nameservers, and entities as structured JSON.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "Domain, IP address, or ASN (e.g. AS13335 or 13335)" },
      type: { type: "string", enum: ["auto", "domain", "ip", "autnum"], description: "Object type (default auto)" },
    },
    required: ["target"],
  },
  async execute(args) {
    const raw = String(args.target || "").trim().replace(/^as(?=\d)/i, "");
    if (!raw) throw new Error("target is required");
    let type = String(args.type || "auto").toLowerCase();
    if (type === "auto") {
      if (/^\d+$/.test(raw)) type = "autnum";
      else if (raw.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) type = "ip";
      else type = "domain";
    }
    const query = type === "domain" ? cleanDomain(raw) : cleanHost(raw);
    const res = await fetchJson(`https://rdap.org/${type}/${encodeURIComponent(query)}`, {
      timeoutMs: 20000,
      headers: { Accept: "application/rdap+json, application/json" },
    });
    if (!res.ok || !res.data) {
      throw new Error(`RDAP ${type}/${query} returned HTTP ${res.status}${res.data?.errorCode ? ` (${res.data.title || res.data.description?.[0] || ""})` : ""}`);
    }
    const d = res.data;
    const entitySummary = (ents) =>
      (ents || []).slice(0, 12).map((e) => {
        const vcard = Array.isArray(e.vcardArray?.[1]) ? e.vcardArray[1] : [];
        const get = (tag) => vcard.find((x) => x[0] === tag)?.[3];
        return {
          roles: e.roles,
          handle: e.handle,
          name: get("fn") || undefined,
          org: get("org") || undefined,
          email: get("email") || undefined,
          url: e.links?.[0]?.href || undefined,
        };
      });
    const nameservers = (d.nameservers || []).map((n) => n.ldhName?.toLowerCase()).filter(Boolean);
    return {
      type,
      query,
      ldhName: d.ldhName?.toLowerCase() || d.name || undefined,
      handle: d.handle,
      status: d.status,
      events: (d.events || []).map((e) => ({ action: e.eventAction, date: e.eventDate })),
      nameservers,
      entities: entitySummary(d.entities),
      startAddress: d.startAddress,
      endAddress: d.endAddress,
      ipVersion: d.ipVersion,
      country: d.country,
      name: d.name,
      remarks: (d.remarks || []).map((r) => truncate(r.description?.join(" ") || "", 300)).slice(0, 4),
    };
  },
});

/* --------------------------- certificate transparency ------------------- */

defineTool({
  id: "cert_transparency",
  label: "Certificate transparency",
  group: "recon",
  brief: "Passive subdomain enumeration from crt.sh certificate logs.",
  description:
    "Passive subdomain enumeration through certificate transparency logs (crt.sh). Returns unique hostnames found in certificates issued for a domain.",
  parameters: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Root domain, e.g. example.com" },
      include_subdomains: { type: "boolean", description: "Include subdomains (default true)" },
      limit: { type: "integer", description: "Max hostnames to return (default 300)" },
    },
    required: ["domain"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const domain = cleanDomain(args.domain);
    if (!domain) throw new Error("domain is required");
    const includeSubs = args.include_subdomains !== false;
    const limit = toInt(args.limit, 300, 1, 2000);
    const q = includeSubs ? `%.${domain}` : domain;
    const url = `https://crt.sh/?q=${encodeURIComponent(q)}&output=json`;
    let data = null;
    let lastError = "";
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const res = await fetchJson(url, { timeoutMs: 25000, headers: { Accept: "application/json" } });
        if (res.status === 200 && res.data) {
          data = res.data;
          break;
        }
        lastError = `crt.sh HTTP ${res.status}`;
      } catch (e) {
        lastError = errMessage(e);
      }
      await new Promise((r) => setTimeout(r, 1200 * (attempt + 1)));
    }
    if (!data) throw new Error(`crt.sh query failed: ${lastError}`);
    const names = new Set();
    if (Array.isArray(data)) {
      for (const row of data) {
        for (const line of String(row?.name_value || "").split(/\r?\n+/)) {
          const name = line.trim().toLowerCase().replace(/^\*\./, "");
          if (name && name.includes(".") && name.endsWith(domain) && !name.includes(" ") && !name.includes("@")) names.add(name);
        }
      }
    }
    const list = Array.from(names).sort();
    return {
      domain,
      certificates: Array.isArray(data) ? data.length : 0,
      total_unique_hostnames: list.length,
      hostnames: list.slice(0, limit),
      truncated: list.length > limit,
    };
  },
});

defineTool({
  id: "cert_info",
  label: "TLS certificate",
  group: "recon",
  brief: "Fetch and parse the live TLS certificate for host:port (SANs, issuer, expiry, fingerprint).",
  description: "Connect with TLS to host:port and return the presented certificate: subject, issuer, SANs, validity dates, days remaining, protocol, cipher, ALPN and SHA-256 fingerprint.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Hostname or IP" },
      port: { type: "integer", description: "TLS port (default 443)" },
      servername: { type: "string", description: "Optional SNI override" },
    },
    required: ["host"],
  },
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 443, 1, 65535);
    const info = await tlsPeerInfo(host, port, { servername: args.servername || undefined });
    return {
      ...info,
      expires: info.days_remaining != null && info.days_remaining < 0 ? "EXPIRED" : info.days_remaining != null && info.days_remaining < 30 ? "expiring soon" : "valid",
    };
  },
});

/* -------------------------------- tls_audit ------------------------------ */

function tlsVersionProbe(host, port, version, servername) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    let socket;
    const finish = (supported, extra = {}) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket?.destroy(); } catch { /* noop */ }
      resolve({ version, supported, ms: Date.now() - started, ...extra });
    };
    const timer = setTimeout(() => finish(false, { error: "timeout" }), 6000);
    try {
      socket = tls.connect({
        host,
        port,
        servername: servername || (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? undefined : host),
        minVersion: version,
        maxVersion: version,
        rejectUnauthorized: false,
        timeout: 5500,
      });
    } catch (e) {
      finish(false, { error: errMessage(e) });
      return;
    }
    socket.once("secureConnect", () => finish(true, { cipher: socket.getCipher()?.name, protocol: socket.getProtocol() }));
    socket.once("error", (e) => finish(false, { error: e.code || e.message }));
    socket.once("timeout", () => finish(false, { error: "timeout" }));
  });
}

defineTool({
  id: "tls_audit",
  label: "TLS audit",
  group: "recon",
  brief: "Test TLS 1.0/1.1/1.2/1.3 support, cipher, ALPN, certificate expiry and weak protocol exposure.",
  description:
    "Actively probe host:port with TLS 1.0, 1.1, 1.2 and 1.3 handshakes to determine supported protocol versions and negotiated ciphers, plus certificate expiry analysis. Flags legacy TLS 1.0/1.1 as weak.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Hostname or IP" },
      port: { type: "integer", description: "TLS port (default 443)" },
    },
    required: ["host"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 443, 1, 65535);
    const versions = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    const probes = await Promise.all(versions.map((v) => tlsVersionProbe(host, port, v)));
    let cert = null;
    try {
      cert = await tlsPeerInfo(host, port);
    } catch {
      /* cert detail optional */
    }
    const supported = probes.filter((p) => p.supported).map((p) => p.version);
    const findings = [];
    if (supported.includes("TLSv1")) findings.push({ severity: "high", issue: "TLS 1.0 supported (deprecated)" });
    if (supported.includes("TLSv1.1")) findings.push({ severity: "high", issue: "TLS 1.1 supported (deprecated)" });
    if (!supported.includes("TLSv1.3")) findings.push({ severity: "low", issue: "TLS 1.3 not supported" });
    if (supported.length === 0) findings.push({ severity: "high", issue: "No TLS version completed a handshake" });
    if (cert?.days_remaining != null) {
      if (cert.days_remaining < 0) findings.push({ severity: "critical", issue: `Certificate expired ${Math.abs(cert.days_remaining)} days ago` });
      else if (cert.days_remaining < 15) findings.push({ severity: "medium", issue: `Certificate expires in ${cert.days_remaining} days` });
    }
    return {
      host,
      port,
      supported_versions: supported,
      probes: probes.map((p) => ({ version: p.version, supported: p.supported, cipher: p.cipher, error: p.error })),
      certificate: cert
        ? {
            subject: cert.subject,
            issuer: cert.issuer,
            days_remaining: cert.days_remaining,
            valid_to: cert.valid_to,
            san_count: cert.subjectaltname.length,
          }
        : undefined,
      findings,
      grade: findings.some((f) => f.severity === "critical" || f.severity === "high") ? "F" : findings.length ? "B" : "A",
    };
  },
});

/* ------------------------------- http_headers ---------------------------- */

function auditHeaders(res) {
  const h = res.headers;
  const checks = [];
  const add = (name, present, detail, severity) => checks.push({ name, present: !!present, detail, severity: present ? "ok" : severity });
  add("strict-transport-security", !!h["strict-transport-security"], h["strict-transport-security"] || "HSTS missing — no forced HTTPS", "medium");
  add("content-security-policy", !!h["content-security-policy"], h["content-security-policy"] ? truncate(h["content-security-policy"], 220) : "CSP missing — no XSS mitigation", "medium");
  add("x-content-type-options", /nosniff/i.test(h["x-content-type-options"] || ""), h["x-content-type-options"] || "X-Content-Type-Options missing", "low");
  add("x-frame-options", !!h["x-frame-options"] || /frame-ancestors/i.test(h["content-security-policy"] || ""), h["x-frame-options"] || (h["content-security-policy"] ? "covered by CSP frame-ancestors" : "Clickjacking protection missing"), "low");
  add("referrer-policy", !!h["referrer-policy"], h["referrer-policy"] || "Referrer-Policy missing", "low");
  add("permissions-policy", !!h["permissions-policy"], h["permissions-policy"] || "Permissions-Policy missing", "info");
  add("cross-origin-opener-policy", !!h["cross-origin-opener-policy"], h["cross-origin-opener-policy"] || "COOP missing", "info");
  add("cross-origin-resource-policy", !!h["cross-origin-resource-policy"], h["cross-origin-resource-policy"] || "CORP missing", "info");
  const exposed = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "via", "x-generator", "x-drupal-cache", "x-debug-token-link"].filter((k) => h[k]);
  const score = checks.reduce((acc, c) => acc + (c.present ? 1 : c.severity === "medium" ? 2 : c.severity === "low" ? 1 : 0), 0);
  const maxScore = checks.reduce((acc, c) => acc + (c.severity === "ok" ? 1 : c.severity === "medium" ? 2 : c.severity === "low" ? 1 : 0), 0);
  const pct = maxScore ? Math.round((score / maxScore) * 100) : 100;
  const grade = pct >= 95 ? "A+" : pct >= 85 ? "A" : pct >= 70 ? "B" : pct >= 55 ? "C" : pct >= 40 ? "D" : "F";
  return { checks, grade, score: pct, information_disclosure: exposed.length ? exposed : undefined };
}

function auditCookies(setCookies) {
  return (setCookies || []).map((raw) => {
    const parts = raw.split(";").map((s) => s.trim());
    const [nv, ...attrs] = parts;
    const name = nv.split("=")[0];
    const attrStr = attrs.join("; ").toLowerCase();
    const flags = {
      secure: /(^|;\s*)secure(\s|;|$)/.test(attrStr),
      httponly: /(^|;\s*)httponly(\s|;|$)/.test(attrStr),
      samesite: (attrs.find((a) => /^samesite=/i.test(a)) || "").split("=")[1] || null,
    };
    const issues = [];
    if (!flags.secure) issues.push("missing Secure");
    if (!flags.httponly) issues.push("missing HttpOnly");
    if (!flags.samesite) issues.push("missing SameSite");
    return { name, ...flags, issues };
  });
}

defineTool({
  id: "http_headers",
  label: "Security headers audit",
  group: "recon",
  brief: "Fetch a URL and audit security headers, cookie flags, info disclosure, redirects and grade.",
  description:
    "Make a real HTTP request to a URL and analyze response headers: HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP/CORP, cookie Secure/HttpOnly/SameSite flags, server banner disclosure and redirect chain. Returns a letter grade and concrete findings.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "URL to audit" },
    },
    required: ["url"],
  },
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const res = await httpRequest(url, { timeoutMs: 18000, maxBytes: 400000 });
    const audit = auditHeaders(res);
    return {
      url,
      final_url: res.finalUrl,
      status: res.status,
      redirects: res.redirects,
      headers: res.headers,
      grade: audit.grade,
      score: audit.score,
      checks: audit.checks,
      information_disclosure: audit.information_disclosure,
      cookies: auditCookies(res.setCookies),
      body_preview: bodyPreview(res.body, 300),
    };
  },
});

/* ----------------------------- tech_fingerprint -------------------------- */

function detectTech(res) {
  const h = res.headers;
  const html = res.body || "";
  const lower = html.toLowerCase();
  const cookies = (res.setCookies || []).join("\n");
  const found = new Map();
  const add = (name, category, evidence, confidence = "high") => {
    if (found.has(name)) {
      const existing = found.get(name);
      if (!existing.evidence.includes(evidence)) existing.evidence = truncate(`${existing.evidence}; ${evidence}`, 180);
      return;
    }
    found.set(name, { name, category, confidence, evidence });
  };
  const server = h.server || "";
  if (server) add("Server", "infrastructure", `Server: ${server}`);
  if (/nginx/i.test(server)) add("Nginx", "web server", `Server: ${server}`);
  if (/apache/i.test(server)) add("Apache HTTP Server", "web server", `Server: ${server}`);
  if (/microsoft-iis/i.test(server)) add("Microsoft IIS", "web server", `Server: ${server}`);
  if (/litespeed/i.test(server)) add("LiteSpeed", "web server", `Server: ${server}`);
  if (/caddy/i.test(server)) add("Caddy", "web server", `Server: ${server}`);
  if (h["x-powered-by"]) {
    add(`X-Powered-By: ${h["x-powered-by"]}`, "framework", `X-Powered-By: ${h["x-powered-by"]}`);
    if (/php/i.test(h["x-powered-by"])) add("PHP", "language", `X-Powered-By: ${h["x-powered-by"]}`);
    if (/express/i.test(h["x-powered-by"])) add("Express", "framework", `X-Powered-By: ${h["x-powered-by"]}`);
    if (/asp\.net/i.test(h["x-powered-by"])) add("ASP.NET", "framework", `X-Powered-By: ${h["x-powered-by"]}`);
  }
  if (h["cf-ray"] || /cloudflare/i.test(server)) add("Cloudflare", "cdn/waf", h["cf-ray"] ? `cf-ray: ${h["cf-ray"]}` : `Server: ${server}`);
  if (h["x-vercel-id"] || /vercel/i.test(server)) add("Vercel", "hosting", "x-vercel-id header");
  if (h["x-nf-request-id"] || /netlify/i.test(server)) add("Netlify", "hosting", "x-nf-request-id header");
  if (h["x-amz-cf-id"] || h["x-amz-request-id"]) add("AWS", "cloud", "Amazon request headers");
  if (h["x-azure-ref"] || h["x-msedge-ref"]) add("Azure", "cloud", "Azure request headers");
  if (h["x-fastly-request-id"] || /fastly/i.test(server)) add("Fastly", "cdn", "Fastly headers");
  if (h["x-served-by"] && /cache/i.test(h["x-served-by"])) add("Fastly/Varnish", "cdn", `x-served-by: ${h["x-served-by"]}`);
  if (h["x-github-request-id"]) add("GitHub Pages", "hosting", "x-github-request-id");
  if (h["x-shopify-stage"] || /shopify/i.test(cookies)) add("Shopify", "ecommerce", "Shopify headers/cookies");
  if (h["x-drupal-cache"] || /drupal/i.test(h["x-generator"] || "")) add("Drupal", "cms", "Drupal headers");
  if (h["x-generator"] && /wordpress/i.test(h["x-generator"])) add("WordPress", "cms", `X-Generator: ${h["x-generator"]}`);
  if (/wp-content|wp-includes|wp-json/i.test(html)) add("WordPress", "cms", "wp-content/wp-json paths in HTML");
  if (/joomla/i.test(html) && /\/media\/jui\/|\/components\/com_/i.test(html)) add("Joomla", "cms", "Joomla asset paths in HTML");
  if (/cdn\.shopify\.com|shopify\.theme/i.test(html)) add("Shopify", "ecommerce", "Shopify CDN/theme assets");
  if (/squarespace/i.test(html)) add("Squarespace", "cms", "Squarespace references in HTML");
  if (/wix\.com|wixstatic\.com/i.test(html)) add("Wix", "cms", "Wix assets in HTML");
  if (/webflow/i.test(html)) add("Webflow", "cms", "Webflow references in HTML");
  if (/ghost/i.test(h["x-powered-by"] || "") || /content="Ghost/i.test(html)) add("Ghost", "cms", "Ghost generator");
  if (/drupal-settings-json/i.test(html)) add("Drupal", "cms", "drupalSettings JSON in HTML");
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1];
  if (generator) add(`Generator: ${generator}`, "meta", `meta generator: ${generator}`);
  if (/__next_data__|_next\/static/i.test(html)) add("Next.js", "framework", "_next/static or __NEXT_DATA__");
  if (/data-reactroot|react(?:-dom)?[.@\/-]|__react/i.test(html)) add("React", "frontend", "React markers");
  if (/__nuxt|_nuxt\//i.test(html)) add("Nuxt", "framework", "Nuxt markers");
  if (/vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js|data-v-[a-f0-9]{6,}/i.test(html)) add("Vue.js", "frontend", "Vue markers");
  if (/ng-version=|angular(?:\.min)?\.js/i.test(html)) add("Angular", "frontend", "Angular markers");
  if (/svelte-kit|__sveltekit/i.test(html)) add("SvelteKit", "framework", "SvelteKit markers");
  if (/jquery/i.test(html)) add("jQuery", "library", "jQuery references");
  if (/bootstrap/i.test(html)) add("Bootstrap", "css framework", "Bootstrap references");
  if (/tailwind/i.test(html)) add("Tailwind CSS", "css framework", "Tailwind references");
  if (/googleapis\.com\/css|fonts\.gstatic\.com/i.test(html)) add("Google Fonts", "third-party", "fonts.googleapis.com");
  if (/googletagmanager\.com|gtag\(/i.test(html)) add("Google Tag Manager", "analytics", "GTM/gtag");
  if (/google-analytics\.com|ga\('create'/i.test(html)) add("Google Analytics", "analytics", "google-analytics.com");
  if (/facebook\.net|fbq\(/i.test(html)) add("Meta Pixel", "analytics", "Facebook pixel");
  if (/hotjar/i.test(html)) add("Hotjar", "analytics", "Hotjar");
  if (/cloudflareinsights|beacon\.min\.js/i.test(html)) add("Cloudflare Insights", "analytics", "beacon.min.js");
  if (/laravel_session|XSRF-TOKEN/i.test(cookies)) add("Laravel", "framework", "Laravel cookies");
  if (/JSESSIONID/.test(cookies)) add("Java", "platform", "JSESSIONID cookie");
  if (/PHPSESSID/.test(cookies)) add("PHP", "language", "PHPSESSID cookie");
  if (/ASP\.NET_SessionId|\.AspNetCore/i.test(cookies)) add("ASP.NET", "framework", "ASP.NET session cookie");
  if (/csrftoken|sessionid/.test(cookies) && /django/i.test(html)) add("Django", "framework", "Django markers");
  if (/cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com/i.test(html)) add("Public CDN", "cdn", "cdnjs/jsdelivr/unpkg references");
  if (/graphql/i.test(html)) add("GraphQL", "api", "GraphQL references in HTML");
  if (h["access-control-allow-origin"] === "*") add("CORS wildcard", "config", "Access-Control-Allow-Origin: *");
  return Array.from(found.values());
}

defineTool({
  id: "tech_fingerprint",
  label: "Technology fingerprint",
  group: "recon",
  brief: "Fingerprint web stack from headers, cookies, HTML structure and assets.",
  description:
    "Fetch a URL and identify web servers, hosting/CDN, WAF, frameworks, CMS, analytics, JS libraries and languages with the concrete evidence for each detection.",
  parameters: {
    type: "object",
    properties: { url: { type: "string", description: "URL to fingerprint" } },
    required: ["url"],
  },
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const res = await httpRequest(url, { timeoutMs: 18000, maxBytes: 800000 });
    const tech = detectTech(res);
    return {
      url,
      final_url: res.finalUrl,
      status: res.status,
      title: res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 160),
      technologies: tech,
      summary: tech.map((t) => `${t.name} (${t.category})`),
    };
  },
});

/* ----------------------------- robots_sitemap ---------------------------- */

function parseRobots(text) {
  const out = { user_agents: [], disallow: [], allow: [], sitemaps: [], crawl_delay: undefined };
  let currentAgents = [];
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line || !line.includes(":")) continue;
    const [keyRaw, ...rest] = line.split(":");
    const key = keyRaw.trim().toLowerCase();
    const value = rest.join(":").trim();
    if (key === "user-agent") {
      currentAgents.push(value);
      if (!out.user_agents.includes(value)) out.user_agents.push(value);
    } else if (key === "disallow" && value) out.disallow.push(value);
    else if (key === "allow" && value) out.allow.push(value);
    else if (key === "sitemap") out.sitemaps.push(value);
    else if (key === "crawl-delay") out.crawl_delay = value;
  }
  out.disallow = unique(out.disallow).slice(0, 200);
  out.allow = unique(out.allow).slice(0, 200);
  out.sitemaps = unique(out.sitemaps).slice(0, 20);
  return out;
}

function parseSitemapXml(xml) {
  const urls = [];
  const sitemaps = [];
  for (const m of String(xml || "").matchAll(/<url>([\s\S]*?)<\/url>/gi)) {
    const loc = m[1].match(/<loc>\s*([^<]+?)\s*<\/loc>/i)?.[1];
    if (loc) urls.push(loc.replace(/&amp;/g, "&"));
  }
  for (const m of String(xml || "").matchAll(/<sitemap>([\s\S]*?)<\/sitemap>/gi)) {
    const loc = m[1].match(/<loc>\s*([^<]+?)\s*<\/loc>/i)?.[1];
    if (loc) sitemaps.push(loc.replace(/&amp;/g, "&"));
  }
  return { urls, sitemaps };
}

defineTool({
  id: "robots_sitemap",
  label: "robots.txt & sitemap",
  group: "recon",
  brief: "Parse robots.txt, disallowed paths, sitemaps and sitemap URL inventory.",
  description:
    "Fetch a site's robots.txt and sitemap.xml (following sitemap indexes up to 8 files). Returns user-agent rules, disallowed/allowed paths, crawl delay, discovered sitemaps and up to 500 URLs.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Base URL or domain" },
      max_urls: { type: "integer", description: "Max URLs to list (default 300, max 1000)" },
    },
    required: ["url"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const base = normalizeUrl(args.url);
    const origin = base.origin;
    const maxUrls = toInt(args.max_urls, 300, 1, 1000);
    let robotsText = "";
    let robotsStatus = 0;
    try {
      const r = await httpRequest(`${origin}/robots.txt`, { timeoutMs: 12000, maxBytes: 300000 });
      robotsStatus = r.status;
      if (r.status === 200) robotsText = r.body;
    } catch { /* no robots */ }
    const robots = parseRobots(robotsText);
    const sitemapQueue = [...robots.sitemaps];
    if (!sitemapQueue.length) sitemapQueue.push(`${origin}/sitemap.xml`);
    const visited = new Set();
    const urls = [];
    const sitemaps = [];
    const errors = [];
    while (sitemapQueue.length && sitemaps.length < 8 && urls.length < maxUrls) {
      const sm = sitemapQueue.shift();
      if (!sm || visited.has(sm)) continue;
      visited.add(sm);
      try {
        const abs = new URL(sm, origin).toString();
        const r = await httpRequest(abs, { timeoutMs: 12000, maxBytes: 1500000 });
        if (r.status !== 200) {
          errors.push(`${abs}: HTTP ${r.status}`);
          continue;
        }
        const parsed = parseSitemapXml(r.body);
        sitemaps.push({ url: abs, urls: parsed.urls.length, child_sitemaps: parsed.sitemaps.length });
        for (const u of parsed.urls) {
          if (urls.length >= maxUrls) break;
          if (!urls.includes(u)) urls.push(u);
        }
        for (const child of parsed.sitemaps) {
          if (!visited.has(child) && sitemapQueue.length < 20) sitemapQueue.push(child);
        }
      } catch (e) {
        errors.push(`${sm}: ${errMessage(e)}`);
      }
    }
    return {
      origin,
      robots_status: robotsStatus || undefined,
      robots_found: !!robotsText,
      user_agents: robots.user_agents,
      disallow: robots.disallow,
      allow: robots.allow,
      crawl_delay: robots.crawl_delay,
      sitemaps,
      url_count: urls.length,
      urls,
      errors: errors.length ? errors.slice(0, 8) : undefined,
    };
  },
});

/* ------------------------------- favicon hash ---------------------------- */

function murmur3_32(buf, seed = 0) {
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const len = buf.length;
  const nblocks = len >> 2;
  const readU32 = (i) => buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24);
  const rotl = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
  for (let i = 0; i < nblocks; i++) {
    let k1 = Math.imul(readU32(i * 4), c1) >>> 0;
    k1 = rotl(k1, 15);
    k1 = Math.imul(k1, c2) >>> 0;
    h1 = (h1 ^ k1) >>> 0;
    h1 = rotl(h1, 13);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }
  let k1 = 0;
  const tail = nblocks * 4;
  switch (len & 3) {
    case 3: k1 ^= buf[tail + 2] << 16;
    case 2: k1 ^= buf[tail + 1] << 8;
    case 1:
      k1 ^= buf[tail];
      k1 = Math.imul(k1, c1) >>> 0;
      k1 = rotl(k1, 15);
      k1 = Math.imul(k1, c2) >>> 0;
      h1 = (h1 ^ k1) >>> 0;
  }
  h1 = (h1 ^ len) >>> 0;
  h1 = (h1 ^ (h1 >>> 16)) >>> 0;
  h1 = Math.imul(h1, 0x85ebca6b) >>> 0;
  h1 = (h1 ^ (h1 >>> 13)) >>> 0;
  h1 = Math.imul(h1, 0xc2b2ae35) >>> 0;
  h1 = (h1 ^ (h1 >>> 16)) >>> 0;
  return h1 | 0;
}

defineTool({
  id: "favicon_hash",
  label: "Favicon hash",
  group: "recon",
  brief: "Fetch /favicon.ico and compute the Shodan-style mmh3 hash plus md5/sha256.",
  description:
    "Fetch a site's favicon and compute the Shodan-compatible mmh3 (MurmurHash3 32-bit) base64 hash used with Shodan/FOFA searches, plus md5 and sha256. Useful for pivoting to infrastructure sharing the same favicon.",
  parameters: {
    type: "object",
    properties: { url: { type: "string", description: "Base URL or favicon URL" } },
    required: ["url"],
  },
  async execute(args) {
    const base = normalizeUrl(args.url);
    const target = /favicon/i.test(base.pathname) ? base.toString() : `${base.origin}/favicon.ico`;
    const res = await httpRequest(target, { timeoutMs: 15000, maxBytes: 400000 });
    if (res.status !== 200 || !res.bytes) throw new Error(`favicon fetch returned HTTP ${res.status} (${res.bytes} bytes)`);
    const buf = res.bodyBuffer;
    const b64 = buf.toString("base64").replace(/(.{76})/g, "$1\n") + "\n";
    const hash = murmur3_32(Buffer.from(b64, "utf8"));
    return {
      url: res.finalUrl,
      status: res.status,
      content_type: res.headers["content-type"],
      size_bytes: buf.length,
      favicon_mmh3: hash,
      favicon_mmh3_base64: Buffer.from(b64, "utf8").toString("base64"),
      md5: crypto.createHash("md5").update(buf).digest("hex"),
      sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    };
  },
});

/* ---------------------------- subdomain_takeover ------------------------- */

defineTool({
  id: "subdomain_takeover",
  label: "Subdomain takeover",
  group: "recon",
  brief: "Check hostnames for dangling CNAMEs pointing to unclaimed cloud services.",
  description:
    "Resolve CNAME chains for one or more hostnames, match them against 24 common SaaS/cloud fingerprints (GitHub Pages, Heroku, S3, CloudFront, Azure, Netlify, Vercel, Shopify, Zendesk, etc.), fetch the host over HTTP and confirm with service-specific 'unclaimed' response signatures.",
  parameters: {
    type: "object",
    properties: {
      hostnames: { type: "string", description: "Comma or newline separated hostnames, e.g. blog.example.com,shop.example.com" },
    },
    required: ["hostnames"],
  },
  timeoutMs: 90000,
  async execute(args) {
    const list = unique(
      String(args.hostnames || "")
        .split(/[\s,;]+/)
        .map((h) => cleanDomain(h))
        .filter(Boolean)
    ).slice(0, 60);
    if (!list.length) throw new Error("hostnames is required");
    const checks = await runPool(list, 8, async (hostname) => {
      let cnameChain = [];
      try {
        cnameChain = await dns.resolveCname(hostname);
      } catch {
        try {
          cnameChain = (await dns.resolveAny(hostname)).filter((r) => r.type === "CNAME").map((r) => r.value);
        } catch {
          cnameChain = [];
        }
      }
      const fp = TAKEOVER_FINGERPRINTS.find((f) => cnameChain.some((c) => f.cname.test(c)));
      if (!fp) return { hostname, cname: cnameChain, service: null, status: "no_known_fingerprint" };
      let body = "";
      let status = 0;
      let finalUrl = "";
      let fetchError;
      for (const scheme of ["https", "http"]) {
        try {
          const res = await httpRequest(`${scheme}://${hostname}/`, { timeoutMs: 12000, maxBytes: 100000 });
          status = res.status;
          body = res.body;
          finalUrl = res.finalUrl;
          break;
        } catch (e) {
          fetchError = errMessage(e);
        }
      }
      const bodyMatch = fp.body.test(body);
      let verdict = "candidate";
      let detail = `CNAME points to ${fp.service} (${cnameChain.join(", ")}); confirm whether the resource is still claimed`;
      if (bodyMatch) {
        verdict = "vulnerable";
        detail = `Dangling ${fp.service} CNAME — response body matches the unclaimed-service signature`;
      } else if (status === 404 || status === 0) {
        verdict = "likely_vulnerable";
        detail = `CNAME points to ${fp.service} but the host returns ${status || "no response"} (${fetchError || "try claiming on " + fp.service})`;
      }
      return { hostname, cname: cnameChain, service: fp.service, http_status: status, final_url: finalUrl, verdict, detail, fetch_error: fetchError };
    });
    const rows = checks.map((r) => r.value).filter(Boolean);
    return {
      checked: list.length,
      findings: rows.filter((r) => r.service),
      vulnerable_count: rows.filter((r) => r.verdict === "vulnerable").length,
      results: rows,
    };
  },
});

/* ------------------------------ email_security --------------------------- */

const DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "email", "20230601", "20221208", "protonmail2", "protonmail3"];

defineTool({
  id: "email_security",
  label: "Email security (SPF/DKIM/DMARC)",
  group: "recon",
  brief: "Audit MX, SPF, DMARC, DKIM selectors, MTA-STS and BIMI via real DNS lookups.",
  description:
    "Check a domain's email authentication posture: MX records, SPF policy, DMARC record and policy, DKIM keys across common selectors, MTA-STS policy and BIMI record. Returns findings and a grade.",
  parameters: {
    type: "object",
    properties: { domain: { type: "string", description: "Domain to check, e.g. example.com" } },
    required: ["domain"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const domain = cleanDomain(args.domain);
    if (!domain) throw new Error("domain is required");
    const txt = (name) => dns.resolveTxt(name).then((rows) => rows.map((r) => r.join(""))).catch(() => []);
    const [mx, rootTxt, dmarcTxt, mtaStsTxt, bimiTxt] = await Promise.all([
      dns.resolveMx(domain).catch(() => []),
      txt(domain),
      txt(`_dmarc.${domain}`),
      txt(`_mta-sts.${domain}`),
      txt(`default._bimi.${domain}`),
    ]);
    const spf = rootTxt.find((t) => /^v=spf1/i.test(t.trim()));
    const dmarc = dmarcTxt.find((t) => /^v=DMARC1/i.test(t.trim()));
    const mtaSts = mtaStsTxt.find((t) => /^v=STSv1/i.test(t.trim()));
    const bimi = bimiTxt.find((t) => /^v=BIMI1/i.test(t.trim()));
    const dkimResults = await runPool(DKIM_SELECTORS, 8, async (sel) => {
      const records = await txt(`${sel}._domainkey.${domain}`);
      const key = records.find((r) => /v=DKIM1|k=|p=/i.test(r));
      return key ? { selector: sel, key: truncate(key, 300) } : null;
    });
    const dkim = dkimResults.map((r) => r.value).filter(Boolean);
    const spfAll = spf?.match(/\b([~+\-?]all)\b/i)?.[1]?.toLowerCase();
    const dmarcPolicy = dmarc?.match(/\bp=(\w+)/i)?.[1]?.toLowerCase();
    const findings = [];
    if (!mx.length) findings.push({ severity: "info", issue: "No MX records found" });
    if (!spf) findings.push({ severity: "high", issue: "No SPF record — domain is spoofable" });
    else if (spfAll === "+all") findings.push({ severity: "critical", issue: "SPF ends in +all — anyone can send mail as this domain" });
    else if (spfAll === "?all" || spfAll === "~all") findings.push({ severity: "medium", issue: `SPF uses weak qualifier ${spfAll}` });
    if (!dmarc) findings.push({ severity: "high", issue: "No DMARC record" });
    else if (dmarcPolicy === "none") findings.push({ severity: "medium", issue: "DMARC policy is p=none (monitor only)" });
    if (!dkim.length) findings.push({ severity: "medium", issue: "No DKIM key found on common selectors" });
    if (!mtaSts) findings.push({ severity: "low", issue: "No MTA-STS record" });
    const score = [mx.length, spf && spfAll === "-all" ? 1 : spf ? 0.5 : 0, dmarcPolicy === "reject" ? 1 : dmarcPolicy === "quarantine" ? 0.75 : dmarc ? 0.3 : 0, dkim.length ? 1 : 0].reduce((a, b) => a + (typeof b === "number" ? b : b ? 1 : 0), 0);
    return {
      domain,
      mx: mx.map((m) => `${m.priority} ${m.exchange}`),
      spf: spf || null,
      spf_all: spfAll || null,
      dmarc: dmarc || null,
      dmarc_policy: dmarcPolicy || null,
      dkim,
      mta_sts: mtaSts || null,
      bimi: bimi || null,
      findings,
      grade: score >= 3.75 ? "A" : score >= 3 ? "B" : score >= 2 ? "C" : score >= 1 ? "D" : "F",
    };
  },
});

/* ------------------------------ wayback_urls ----------------------------- */

defineTool({
  id: "wayback_urls",
  label: "Wayback Machine URLs",
  group: "recon",
  brief: "List historical URLs for a domain from the Wayback Machine CDX API.",
  description:
    "Query the Wayback Machine CDX API for archived URLs under a domain. Returns unique historical URLs (optionally filtered by regex or mimetype). Useful for finding forgotten endpoints, parameters and old assets.",
  parameters: {
    type: "object",
    properties: {
      domain: { type: "string", description: "Domain, e.g. example.com" },
      limit: { type: "integer", description: "Max URLs (default 200, max 1000)" },
      include_all: { type: "boolean", description: "Include non-200 and non-HTML captures (default false)" },
      filter: { type: "string", description: "Optional regex to filter result URLs" },
      match_type: { type: "string", enum: ["domain", "prefix", "exact"], description: "CDX match type (default domain)" },
    },
    required: ["domain"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const domain = cleanDomain(args.domain);
    if (!domain) throw new Error("domain is required");
    const limit = toInt(args.limit, 200, 1, 1000);
    const matchType = ["domain", "prefix", "exact"].includes(String(args.match_type)) ? String(args.match_type) : "domain";
    let url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&matchType=${matchType}&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=${limit}`;
    if (args.include_all !== true) {
      url += "&filter=statuscode:200&filter=mimetype:text/html";
    }
    const res = await fetchJson(url, { timeoutMs: 30000 });
    if (!res.ok) throw new Error(`Wayback CDX returned HTTP ${res.status}`);
    const rows = Array.isArray(res.data) ? res.data.slice(1) : [];
    const filterRe = args.filter ? new RegExp(String(args.filter), "i") : null;
    const results = rows
      .map((r) => ({ url: r[0], timestamp: r[1], status: r[2], mimetype: r[3] }))
      .filter((r) => (filterRe ? filterRe.test(r.url) : true));
    return { domain, total: results.length, urls: results };
  },
});

/* ------------------------------- url_unshorten --------------------------- */

defineTool({
  id: "url_unshorten",
  label: "URL redirect chain",
  group: "recon",
  brief: "Follow a URL's redirect chain and show every hop, status code and final destination.",
  description: "Request a URL with redirects enabled (up to 10 hops) and return the full redirect chain with status codes, final URL, response headers and body preview. Use for unshortening links and detecting redirect chains.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "URL to trace" },
      max_redirects: { type: "integer", description: "Max hops (default 8, max 15)" },
    },
    required: ["url"],
  },
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const res = await httpRequest(url, { timeoutMs: 20000, followRedirects: true, maxRedirects: toInt(args.max_redirects, 8, 0, 15), maxBytes: 200000 });
    return {
      url,
      hops: res.redirects.length,
      redirects: res.redirects,
      final_url: res.finalUrl,
      status: res.status,
      title: res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 160),
      body_preview: bodyPreview(res.body, 300),
    };
  },
});

/* ----------------------------- cloud_bucket_scan ------------------------- */

defineTool({
  id: "cloud_bucket_scan",
  label: "Cloud bucket scan",
  group: "recon",
  brief: "Check S3, GCS and Azure blob storage names for missing or public buckets.",
  description:
    "Given one or more bucket base names, query AWS S3, Google Cloud Storage and Azure Blob Storage endpoints and classify each as public-listing, exists-private, or not-found. Real HTTP requests to each cloud provider.",
  parameters: {
    type: "object",
    properties: {
      names: { type: "string", description: "Bucket base names (comma/newline separated), e.g. acme, acme-backup, acme-dev" },
      providers: { type: "string", description: "Comma list of providers: s3, gcs, azure (default all)" },
    },
    required: ["names"],
  },
  timeoutMs: 90000,
  async execute(args) {
    const names = unique(String(args.names || "").split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter((s) => /^[a-z0-9][a-z0-9.-]{1,60}[a-z0-9]$/.test(s)));
    if (!names.length) throw new Error("provide valid bucket names (lowercase letters, digits, dots, hyphens)");
    const providers = String(args.providers || "s3,gcs,azure").toLowerCase().split(/[\s,]+/).filter((p) => ["s3", "gcs", "azure"].includes(p));
    const tasks = [];
    for (const name of names.slice(0, 20)) {
      for (const p of providers) tasks.push({ name, provider: p });
    }
    const results = await runPool(tasks, 10, async ({ name, provider }) => {
      let url;
      if (provider === "s3") url = `https://${name}.s3.amazonaws.com/`;
      else if (provider === "gcs") url = `https://storage.googleapis.com/${name}/`;
      else url = `https://${name}.blob.core.windows.net/?comp=list`;
      try {
        const res = await httpRequest(url, { timeoutMs: 12000, maxBytes: 80000 });
        const body = res.body || "";
        let verdict = "unknown";
        let detail = "";
        if (provider === "s3") {
          if (/<ListBucketResult/.test(body)) { verdict = "public_listing"; detail = "bucket allows anonymous listing"; }
          else if (/NoSuchBucket/i.test(body)) { verdict = "not_found"; detail = "bucket does not exist"; }
          else if (/AccessDenied/i.test(body)) { verdict = "exists_private"; detail = "bucket exists, anonymous list denied"; }
        } else if (provider === "gcs") {
          if (/<ListBucketResult/.test(body)) { verdict = "public_listing"; detail = "bucket allows anonymous listing"; }
          else if (/NoSuchBucket/i.test(body)) { verdict = "not_found"; detail = "bucket does not exist"; }
          else if (/AccessDenied|Forbidden|401|403/i.test(body + res.status)) { verdict = "exists_private"; detail = "bucket exists, access denied"; }
        } else {
          if (/<EnumerationResults/.test(body)) { verdict = "public_listing"; detail = "blob container allows anonymous listing"; }
          else if (/ContainerNotFound/i.test(body)) { verdict = "not_found"; detail = "container does not exist"; }
          else if (/AuthenticationFailed|AuthorizationFailure|403|409/i.test(body + res.status)) { verdict = "exists_private"; detail = "container exists or name reserved, access denied"; }
        }
        return { name, provider, url, status: res.status, verdict, detail, content_type: res.headers["content-type"] };
      } catch (e) {
        return { name, provider, url, status: 0, verdict: "error", detail: errMessage(e) };
      }
    });
    const rows = results.map((r) => r.value).filter(Boolean);
    return {
      scanned: rows.length,
      public_listing: rows.filter((r) => r.verdict === "public_listing"),
      exists_private: rows.filter((r) => r.verdict === "exists_private"),
      results: rows,
    };
  },
});

/* ----------------------------- shodan internetdb ------------------------- */

defineTool({
  id: "shodan_internetdb",
  label: "Shodan InternetDB",
  group: "recon",
  brief: "Free Shodan InternetDB data for an IP: open ports, hostnames, tags, CPEs, vulns.",
  description: "Query Shodan's free InternetDB API for an IP address. Returns observed open ports, hostnames, tags, CPEs and known CVE IDs without an API key.",
  parameters: {
    type: "object",
    properties: { ip: { type: "string", description: "IPv4 address" } },
    required: ["ip"],
  },
  async execute(args) {
    const ip = cleanHost(args.ip);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) throw new Error("ip must be an IPv4 address");
    const res = await fetchJson(`https://internetdb.shodan.io/${ip}`, { timeoutMs: 15000 });
    if (res.status === 404) return { ip, found: false, detail: "no record in Shodan InternetDB" };
    if (!res.ok) throw new Error(`InternetDB returned HTTP ${res.status}`);
    const d = res.data || {};
    return { ip, found: true, ports: d.ports || [], hostnames: d.hostnames || [], cpes: d.cpes || [], tags: d.tags || [], vulns: d.vulns || [] };
  },
});
