import http2 from "node:http2";
import tls from "node:tls";
import { defineTool } from "../registry.js";
import { DEFAULT_UA, fetchJson, headerValue, httpRequest, bodyPreview } from "../lib/http.js";
import { COMMON_CREDS, PASSWORDS } from "../lib/wordlists.js";
import { bodyHash, listFrom, similarity } from "../lib/web.js";
import { cleanHost, cleanDomain, errMessage, isIp, normalizeUrl, runPool, toInt, truncate, unique } from "../lib/util.js";

/* ---------------------------- basic_auth_audit --------------------------- */

function buildCredPairs(args) {
  const usernames = listFrom(args.usernames);
  const passwords = typeof args.passwords === "string" && args.passwords.trim() ? args.passwords.split(/[\r\n,]+/).map((s) => s.trim()).filter((s) => s.length > 0 || args.passwords.includes("empty")) : [];
  if (usernames.length && passwords.length) {
    const out = [];
    for (const u of usernames) for (const p of passwords) out.push([u, p]);
    return out;
  }
  if (usernames.length) {
    const top = ["", "password", "admin", "123456", "admin123", "letmein", "changeme"];
    const out = [];
    for (const u of usernames) for (const p of top) out.push([u, p]);
    return out;
  }
  if (passwords.length) {
    const top = ["admin", "root", "administrator", "user"];
    const out = [];
    for (const u of top) for (const p of passwords) out.push([u, p]);
    return out;
  }
  const out = [...COMMON_CREDS];
  for (const u of ["admin", "root", "user", "administrator"]) for (const p of PASSWORDS.slice(0, 40)) out.push([u, p]);
  return out;
}

defineTool({
  id: "basic_auth_audit",
  label: "HTTP Basic auth audit",
  group: "web",
  brief: "Test a Basic-auth protected URL against built-in default credential pairs and custom user/pass lists.",
  description:
    "Audit HTTP Basic authentication. Confirms the endpoint issues a Basic challenge, then tests credential pairs (built-in curated default credentials for admin/root/tomcat/jenkins/etc., or custom username/password lists) via real Authorization: Basic requests with low concurrency. Reports working credentials, rate limiting (429) and lockout signals (403 after attempts).",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Protected URL (http or https)" },
      usernames: { type: "string", description: "Optional usernames (comma separated) to test against a small password set" },
      passwords: { type: "string", description: "Optional passwords (comma/newline separated) to test with admin/root/user/administrator" },
      max_attempts: { type: "integer", description: "Max credential pairs to try (default 40, max 150)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 20000)" },
      concurrency: { type: "integer", description: "Parallel attempts (default 3, max 8)" },
      headers: { type: "object", description: "Optional extra request headers" },
    },
    required: ["url"],
  },
  timeoutMs: 120000,
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const timeoutMs = toInt(args.timeout_ms, 8000, 1500, 20000);
    const extraHeaders = args.headers && typeof args.headers === "object" ? args.headers : {};
    const baseline = await httpRequest(url, { timeoutMs, maxBytes: 120000, followRedirects: false, headers: { ...extraHeaders, "User-Agent": DEFAULT_UA } });
    const challenge = (headerValue(baseline.headers, "www-authenticate") || "").toLowerCase();
    if (baseline.status !== 401 && !challenge.includes("basic")) {
      return {
        url,
        basic_auth_challenge: false,
        baseline_status: baseline.status,
        www_authenticate: headerValue(baseline.headers, "www-authenticate"),
        tested: 0,
        found: [],
        detail: "target did not respond with HTTP 401 / Basic challenge; not an HTTP Basic protected endpoint",
      };
    }
    const maxAttempts = toInt(args.max_attempts, 40, 1, 150);
    const pairs = buildCredPairs(args).slice(0, maxAttempts);
    const concurrency = toInt(args.concurrency, 3, 1, 8);
    let rateLimited = false;
    let lockout = false;
    const results = await runPool(pairs, concurrency, async ([username, password]) => {
      if (rateLimited) return null;
      try {
        const res = await httpRequest(url, {
          timeoutMs,
          maxBytes: 120000,
          followRedirects: false,
          headers: { ...extraHeaders, "User-Agent": DEFAULT_UA, Authorization: `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}` },
        });
        if (res.status === 429) rateLimited = true;
        if (res.status === 403 && baseline.status === 401) lockout = true;
        const ok = res.status !== 401 && res.status !== 403 && res.status !== 429 && res.status > 0;
        if (!ok) return null;
        return { username, password, status: res.status, bytes: res.bytes, location: headerValue(res.headers, "location"), elapsed_ms: res.totalMs, title: res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 100) };
      } catch (e) {
        return null;
      }
    });
    const found = results.filter((r) => r.ok && r.value).map((r) => r.value);
    return {
      url,
      basic_auth_challenge: true,
      www_authenticate: headerValue(baseline.headers, "www-authenticate"),
      realm: (headerValue(baseline.headers, "www-authenticate") || "").match(/realm=["']?([^"',]+)/i)?.[1],
      baseline_status: baseline.status,
      tested: pairs.length,
      found_count: found.length,
      found,
      rate_limited: rateLimited || undefined,
      possible_lockout: lockout || undefined,
    };
  },
});

/* ---------------------------- host_header_scan --------------------------- */

defineTool({
  id: "host_header_scan",
  label: "Host header injection",
  group: "web",
  brief: "Probe Host header and X-Forwarded-Host/X-Original-URL variants for reflection or routing changes.",
  description:
    "Test a URL for Host header injection and host-header routing issues. Sends arbitrary Host values (attacker domain, localhost, 127.0.0.1, 0.0.0.0, custom) and forwarded-host / URL-rewrite headers (X-Forwarded-Host, X-Host, X-Forwarded-Server, Forwarded, X-Original-URL, X-Rewrite-URL), comparing against the default-host baseline. Flags host reflection in body or redirect Location, response differences per Host, and admin-path rewrite effects.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL" },
      hosts: { type: "string", description: "Optional custom Host values (comma separated)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 9000, max 20000)" },
    },
    required: ["url"],
  },
  timeoutMs: 90000,
  async execute(args) {
    const url = normalizeUrl(args.url);
    const timeoutMs = toInt(args.timeout_ms, 9000, 1500, 20000);
    const baseline = await httpRequest(url.toString(), { timeoutMs, maxBytes: 400000, followRedirects: false });
    const base = { status: baseline.status, bytes: baseline.bytes, hash: bodyHash(baseline.body), location: headerValue(baseline.headers, "location") };
    const customHosts = listFrom(args.hosts);
    const hostValues = unique([...customHosts, "evil.nyx.test", "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "internal", `${url.hostname}.evil.nyx.test`]);
    const probes = [];
    for (const hostValue of hostValues) {
      try {
        const res = await httpRequest(url.toString(), { timeoutMs, maxBytes: 400000, followRedirects: false, headers: { Host: hostValue, "User-Agent": DEFAULT_UA } });
        const loc = headerValue(res.headers, "location") || "";
        const bodyReflected = res.body.includes(hostValue);
        const locReflected = loc.includes(hostValue);
        const fp = { status: res.status, bytes: res.bytes, hash: bodyHash(res.body), location: loc || undefined };
        probes.push({
          kind: "host",
          value: hostValue,
          ...fp,
          body_reflected: bodyReflected,
          location_reflected: locReflected,
          status_changed: res.status !== baseline.status,
          body_changed: fp.hash !== base.hash,
          similarity: similarity(baseline.body, res.body),
        });
      } catch (e) {
        probes.push({ kind: "host", value: hostValue, error: errMessage(e) });
      }
    }
    const headerVariants = [
      ["X-Forwarded-Host", "evil.nyx.test"],
      ["X-Host", "evil.nyx.test"],
      ["X-Forwarded-Server", "evil.nyx.test"],
      ["Forwarded", "host=evil.nyx.test;proto=https"],
      ["X-Original-URL", "/admin"],
      ["X-Rewrite-URL", "/admin"],
      ["X-Forwarded-Prefix", "/admin"],
      ["X-Forwarded-For", "127.0.0.1"],
      ["X-Real-IP", "127.0.0.1"],
      ["X-Originating-IP", "127.0.0.1"],
      ["X-Custom-IP-Authorization", "127.0.0.1"],
    ];
    for (const [name, value] of headerVariants) {
      try {
        const res = await httpRequest(url.toString(), { timeoutMs, maxBytes: 400000, followRedirects: false, headers: { [name]: value, "User-Agent": DEFAULT_UA } });
        const loc = headerValue(res.headers, "location") || "";
        const reflected = res.body.includes("evil.nyx.test") || loc.includes("evil.nyx.test");
        const fp = { status: res.status, bytes: res.bytes, hash: bodyHash(res.body), location: loc || undefined };
        probes.push({
          kind: "header",
          header: name,
          value,
          ...fp,
          reflected,
          status_changed: res.status !== baseline.status,
          body_changed: fp.hash !== base.hash,
          similarity: similarity(baseline.body, res.body),
        });
      } catch (e) {
        probes.push({ kind: "header", header: name, value, error: errMessage(e) });
      }
    }
    const findings = [];
    for (const p of probes) {
      if (p.error) continue;
      if (p.kind === "host" && (p.body_reflected || p.location_reflected)) {
        findings.push({ severity: "high", host: p.value, issue: `Host header reflected in ${p.location_reflected ? "redirect Location" : "response body"} — password-reset poisoning / cache poisoning risk` });
      } else if (p.kind === "host" && (p.status_changed || (p.body_changed && p.similarity < 0.97))) {
        findings.push({ severity: "medium", host: p.value, issue: `Response differs for Host: ${p.value} (status ${p.status}, ${p.bytes} bytes) — possible hidden vhost or routing trust` });
      }
      if (p.kind === "header" && p.reflected) findings.push({ severity: "medium", header: p.header, issue: `${p.header} value reflected in response — proxy/header trust misconfiguration` });
      if (p.kind === "header" && ["X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix"].includes(p.header) && (p.status_changed || (p.body_changed && p.similarity < 0.96))) {
        findings.push({ severity: "high", header: p.header, issue: `${p.header}: ${p.value} changed the response (status ${baseline.status} -> ${p.status}, similarity ${p.similarity}) — path override / auth bypass candidate` });
      }
      if (p.kind === "header" && /IP|Forwarded-For/.test(p.header) && (p.status_changed || (p.body_changed && p.similarity < 0.96))) {
        findings.push({ severity: "medium", header: p.header, issue: `${p.header}: ${p.value} changed the response — IP-based access control may trust this header` });
      }
    }
    return {
      url: url.toString(),
      baseline: { status: baseline.status, bytes: baseline.bytes, title: baseline.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim().slice(0, 100), location: base.location },
      tested: probes.length,
      probes,
      finding_count: findings.length,
      findings,
    };
  },
});

/* ------------------------------- http2_probe ----------------------------- */

defineTool({
  id: "http2_probe",
  label: "HTTP/2 probe",
  group: "web",
  brief: "Check HTTP/2 support via ALPN, perform a real HTTP/2 request and report protocol, status and headers.",
  description:
    "Probe a TLS endpoint for HTTP/2 support: opens a TLS connection offering ALPN h2/http1.1, performs a real HTTP/2 request with node:http2 when h2 is negotiated, and falls back to an HTTPS/1.1 request for comparison. Reports negotiated ALPN, HTTP/2 status, response headers, body preview, bytes and timing.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Hostname or IP" },
      port: { type: "integer", description: "TLS port (default 443)" },
      path: { type: "string", description: "Request path (default /)" },
      timeout_ms: { type: "integer", description: "Timeout ms (default 10000, max 25000)" },
    },
    required: ["host"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 443, 1, 65535);
    const path = String(args.path || "/").startsWith("/") ? String(args.path || "/") : `/${args.path}`;
    const timeoutMs = toInt(args.timeout_ms, 10000, 2000, 25000);
    const sni = isIp(host) ? undefined : host;
    const alpn = await new Promise((resolve) => {
      let done = false;
      const sock = tls.connect({ host, port, servername: sni, rejectUnauthorized: false, ALPNProtocols: ["h2", "http/1.1"], timeout: timeoutMs });
      const finish = (v) => { if (done) return; done = true; try { sock.destroy(); } catch { /* noop */ } resolve(v); };
      sock.once("secureConnect", () => finish({ negotiated: sock.alpnProtocol || null, protocol: sock.getProtocol(), cipher: sock.getCipher()?.name }));
      sock.once("timeout", () => finish({ negotiated: null, error: "timeout" }));
      sock.once("error", (e) => finish({ negotiated: null, error: e.code || e.message }));
    });
    const out = { host, port, path, alpn, http2_supported: alpn.negotiated === "h2" };
    if (alpn.negotiated !== "h2") {
      try {
        const r = await httpRequest(`https://${host}:${port}${path}`, { insecure: true, servername: sni, timeoutMs, maxBytes: 120000, headers: { "User-Agent": DEFAULT_UA } });
        out.http1 = { status: r.status, headers: r.headers, bytes: r.bytes, preview: bodyPreview(r.body, 300), elapsed_ms: r.totalMs };
      } catch (e) {
        out.http1 = { error: errMessage(e) };
      }
      return out;
    }
    const h2 = await new Promise((resolve) => {
      const started = Date.now();
      let done = false;
      let client;
      const finish = (v) => { if (done) return; done = true; clearTimeout(timer); try { client?.close(); } catch { /* noop */ } resolve({ ...v, elapsed_ms: Date.now() - started }); };
      const timer = setTimeout(() => finish({ error: `HTTP/2 timed out after ${timeoutMs}ms` }), timeoutMs);
      try {
        client = http2.connect(`https://${host}:${port}`, { rejectUnauthorized: false, servername: sni });
      } catch (e) {
        finish({ error: errMessage(e) });
        return;
      }
      client.once("error", (e) => finish({ error: errMessage(e) }));
      client.once("connect", () => {
        const req = client.request({ ":method": "GET", ":path": path, ":authority": host, "user-agent": DEFAULT_UA, accept: "*/*" });
        let status = 0;
        let headers = {};
        let body = "";
        let bytes = 0;
        req.on("response", (h) => { status = Number(h[":status"] || 0); headers = Object.fromEntries(Object.entries(h).filter(([k]) => !k.startsWith(":"))); });
        req.setEncoding("utf8");
        req.on("data", (chunk) => { bytes += Buffer.byteLength(chunk); if (body.length < 12000) body += chunk; });
        req.on("end", () => finish({ status, headers, bytes, preview: bodyPreview(body, 400), body: truncate(body, 4000) }));
        req.on("error", (e) => finish({ error: errMessage(e) }));
        req.end();
      });
    });
    out.http2 = h2;
    return out;
  },
});

/* ------------------------------- firebase_audit -------------------------- */

async function fbProbe(url, timeoutMs) {
  try {
    const res = await httpRequest(url, { timeoutMs, maxBytes: 300000, followRedirects: false, headers: { Accept: "application/json" } });
    let json = null;
    try { json = JSON.parse(res.body); } catch { /* noop */ }
    return { url, status: res.status, bytes: res.bytes, json, preview: truncate(res.body, 500), content_type: headerValue(res.headers, "content-type") };
  } catch (e) {
    return { url, status: 0, error: errMessage(e) };
  }
}

defineTool({
  id: "firebase_audit",
  label: "Firebase misconfiguration audit",
  group: "web",
  brief: "Check a Firebase project for public Realtime DB, Firestore, Cloud Storage and Hosting exposure.",
  description:
    "Audit a Firebase project ID for common misconfigurations using real unauthenticated requests: Realtime Database /.json?shallow=true on both legacy and regional default RTDB hostnames, Firestore REST document listing, Cloud Storage object listing (default bucket), and Hosting sites. Classifies each as publicly readable, permission denied, or not found and flags readable data stores.",
  parameters: {
    type: "object",
    properties: {
      project: { type: "string", description: "Firebase project ID, e.g. my-app-12345" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 9000, max 20000)" },
    },
    required: ["project"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const raw = String(args.project || "").trim().replace(/^https?:\/\//i, "").split("/")[0];
    const project = cleanDomain(raw.replace(/\.(firebaseio\.com|firebaseapp\.com|web\.app|appspot\.com)$/i, ""));
    if (!/^[a-z0-9][a-z0-9-]{2,40}$/i.test(project)) throw new Error("project must be a Firebase project ID (lowercase letters, digits, hyphens)");
    const timeoutMs = toInt(args.timeout_ms, 9000, 2000, 20000);
    const checks = await Promise.all([
      fbProbe(`https://${project}.firebaseio.com/.json?shallow=true`, timeoutMs),
      fbProbe(`https://${project}-default-rtdb.firebaseio.com/.json?shallow=true`, timeoutMs),
      fbProbe(`https://firestore.googleapis.com/v1/projects/${encodeURIComponent(project)}/databases/(default)/documents?pageSize=5`, timeoutMs),
      fbProbe(`https://firebasestorage.googleapis.com/v0/b/${encodeURIComponent(project)}.appspot.com/o?maxResults=5`, timeoutMs),
      fbProbe(`https://firebasestorage.googleapis.com/v0/b/${encodeURIComponent(project)}.firebasestorage.app/o?maxResults=5`, timeoutMs),
      fbProbe(`https://${project}.web.app/`, timeoutMs),
      fbProbe(`https://${project}.firebaseapp.com/`, timeoutMs),
    ]);
    const [rtdbLegacy, rtdbDefault, firestore, storageAppspot, storageAlt, hostingWeb, hostingApp] = checks;
    const classifyRtdb = (c) => {
      if (c.error) return { status: "error", detail: c.error };
      if (c.status === 200) {
        const readable = c.json !== null && typeof c.json === "object" && Object.keys(c.json).length >= 0 && !/permission_denied/i.test(c.preview || "");
        return { status: readable ? "public_read" : "unreadable", http: 200, keys: c.json && typeof c.json === "object" ? Object.keys(c.json).slice(0, 40) : [], sample: truncate(JSON.stringify(c.json), 800) };
      }
      if (c.status === 401 || c.status === 403 || /Permission denied/i.test(c.preview || "")) return { status: "permission_denied", http: c.status, detail: c.preview };
      return { status: "not_found", http: c.status, detail: c.preview };
    };
    const rtdb1 = classifyRtdb(rtdbLegacy);
    const rtdb2 = classifyRtdb(rtdbDefault);
    const fs = firestore.status === 200 && firestore.json
      ? { status: "public_read", http: 200, document_count: (firestore.json.documents || []).length, sample_fields: (firestore.json.documents || []).slice(0, 3).map((d) => ({ name: d.name, fields: Object.keys(d.fields || {}) })), next_page_token: firestore.json.nextPageToken || undefined }
      : firestore.status === 403
        ? { status: "permission_denied", http: 403, detail: truncate(firestore.json?.error?.message || firestore.preview, 200) }
        : firestore.status === 200
          ? { status: "empty_or_unreadable", http: 200, detail: firestore.preview }
          : { status: "not_found_or_error", http: firestore.status, detail: truncate(firestore.json?.error?.message || firestore.preview || firestore.error || "", 200) };
    const classifyStorage = (c) => {
      if (c.status === 200 && c.json && Array.isArray(c.json.items)) return { status: "public_listing", http: 200, item_count: c.json.items.length, items: c.json.items.slice(0, 10).map((i) => ({ name: i.name, size: i.size, updated: i.updated })) };
      if (c.status === 200 && c.json && !c.json.items && !c.json.error) return { status: "empty_or_private", http: 200, detail: "bucket responded without item list" };
      if (c.status === 401 || c.status === 403 || c.json?.error?.code === 403) return { status: "permission_denied_or_missing", http: c.status, detail: truncate(c.json?.error?.message || c.preview, 200) };
      return { status: "not_found", http: c.status, detail: truncate(c.json?.error?.message || c.preview || c.error || "", 200) };
    };
    const hosting = [hostingWeb, hostingApp].map((c) => ({ url: c.url, status: c.status, live: c.status === 200, title: String(c.preview || "").match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.slice(0, 100), error: c.error }));
    const findings = [];
    if (rtdb1.status === "public_read") findings.push({ severity: "critical", issue: `Realtime Database is publicly readable at ${rtdb1.url || `${project}.firebaseio.com`} (top-level keys: ${(rtdb1.keys || []).slice(0, 10).join(", ") || "root readable"})` });
    if (rtdb2.status === "public_read") findings.push({ severity: "critical", issue: `Default Realtime Database is publicly readable at ${project}-default-rtdb.firebaseio.com (top-level keys: ${(rtdb2.keys || []).slice(0, 10).join(", ") || "root readable"})` });
    if (fs.status === "public_read") findings.push({ severity: "critical", issue: `Firestore database is publicly listable via REST (${fs.document_count} documents on first page)` });
    for (const [label, s] of [["appspot.com", storageAppspot], ["firebasestorage.app", storageAlt]]) {
      if (s.status === 200 && s.json && Array.isArray(s.json.items)) findings.push({ severity: "high", issue: `Cloud Storage bucket ${project}.${label} allows public object listing (${s.json.items.length} items on first page)` });
    }
    const hostingErr = hosting[0].error || "";
    if (hostingErr && rtdb1.status === "not_found" && rtdb2.status === "not_found" && fs.status !== "public_read") findings.push({ severity: "info", issue: `Project endpoints unreachable (${hostingErr}); verify the project ID` });
    return {
      project,
      rtdb: { legacy: { url: rtdbLegacy.url, ...rtdb1 }, regional_default: { url: rtdbDefault.url, ...rtdb2 } },
      firestore: { url: firestore.url, ...fs },
      storage: { appspot: { url: storageAppspot.url, ...classifyStorage(storageAppspot) }, firebasestorage: { url: storageAlt.url, ...classifyStorage(storageAlt) } },
      hosting,
      findings,
      verdict: findings.some((f) => ["critical", "high"].includes(f.severity)) ? "vulnerable" : "no_public_data_found",
    };
  },
});
