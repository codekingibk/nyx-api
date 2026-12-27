import net from "node:net";
import dgram from "node:dgram";
import dns from "node:dns/promises";
import { defineTool } from "../registry.js";
import { httpRequest, headerValue, bodyPreview } from "../lib/http.js";
import { PORT_PRESETS, parsePortSpec, resolveHost, tcpConnect, tcpExchange, tlsPeerInfo, guessService, SERVICE_BY_PORT } from "../lib/net.js";
import { cleanHost, errMessage, isIp, isIpv4, normalizeUrl, runPool, toInt, truncate, unique, sleep } from "../lib/util.js";

function printable(data, max = 700) {
  return truncate(
    String(data || "")
      .replace(/\u0000/g, "")
      .replace(/[^\x09\x0a\x0d\x20-\x7e]/g, ".")
      .replace(/\r/g, ""),
    max
  );
}

/* -------------------------------- port scan ------------------------------ */

const HTTP_PORTS = new Set([80, 81, 443, 3000, 4443, 5000, 5173, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 10000]);

async function quickBanner(host, port, tls, timeoutMs) {
  const readMs = Math.min(timeoutMs, 900);
  const res = await tcpExchange(host, port, { tls, readMs, connectMs: timeoutMs + 800, maxBytes: 4096, waitForClose: false });
  const first = String(res.data || "").split(/\r?\n/).find((l) => l.trim());
  return first ? printable(first, 200) : undefined;
}

defineTool({
  id: "port_scan",
  label: "TCP port scan",
  group: "network",
  brief: "Concurrent TCP connect scan with presets (top, top20, web, db, remote, mail) or custom ports (e.g. 1-1024), banner grab.",
  description:
    "High-concurrency TCP connect() port scanner. Accepts presets (top, top20, web, db, windows, remote, mail) or custom ranges/lists like '1-1024' or '22,80,443,8000-8100' (up to 2048 ports). Optionally grabs service banners/TLS on open ports. Returns open ports with guessed services and timing.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "Hostname or IP address" },
      ports: { type: "string", description: "Preset name or port spec, e.g. 'top', 'top20', 'web', '1-1024', '22,80,443' (default top)" },
      timeout_ms: { type: "integer", description: "Per-port connect timeout in ms (default 1200, max 10000)" },
      concurrency: { type: "integer", description: "Parallel probes (default 150, max 400)" },
      banner: { type: "boolean", description: "Grab a quick banner/TLS on open ports (default false)" },
    },
    required: ["target"],
  },
  timeoutMs: 120000,
  async execute(args) {
    const target = cleanHost(args.target);
    if (!target) throw new Error("target is required");
    const ip = await resolveHost(target);
    const timeoutMs = toInt(args.timeout_ms, 1200, 100, 10000);
    const concurrency = toInt(args.concurrency, 150, 1, 400);
    const spec = parsePortSpec(args.ports || "top", { maxPorts: 2048, defaultPreset: "top" });
    const started = Date.now();
    const results = await runPool(spec.ports, concurrency, async (port) => {
      const r = await tcpConnect(ip, port, timeoutMs);
      if (!r.open) return null;
      const isTls = port === 443 || port === 8443 || port === 4443 || (port === 993 || port === 995 || port === 465);
      let banner;
      if (args.banner === true) {
        try {
          banner = await quickBanner(ip, port, isTls, timeoutMs);
        } catch { /* optional */ }
      }
      return { port, ms: r.ms, service: guessService(port, banner || ""), banner };
    });
    const open = results.filter((r) => r.ok && r.value).map((r) => r.value);
    open.sort((a, b) => a.port - b.port);
    return {
      target,
      ip,
      port_spec: spec.label,
      ports_requested: spec.total,
      ports_scanned: spec.ports.length,
      open_count: open.length,
      open_ports: open,
      closed_or_filtered: spec.ports.length - open.length,
      duration_ms: Date.now() - started,
    };
  },
});

/* ------------------------------ service scan ----------------------------- */

function serviceProbe(port) {
  const tls = [443, 465, 993, 995, 6443, 8443, 9443, 2376].includes(port);
  if (HTTP_PORTS.has(port) || tls) {
    return { tls, send: `GET / HTTP/1.0\r\nHost: target\r\nUser-Agent: nyx-service-scan\r\nAccept: */*\r\nConnection: close\r\n\r\n`, readMs: 1800, label: tls ? "https" : "http" };
  }
  if (port === 6379) return { tls: false, send: "PING\r\nINFO server\r\n", readMs: 1500, label: "redis" };
  if (port === 11211) return { tls: false, send: "version\r\nstats\r\n", readMs: 1500, label: "memcached" };
  if (port === 5432) return { tls: false, send: Buffer.from("0000000804d2162f", "hex"), readMs: 1200, label: "postgres" };
  if (port === 3306) return { tls: false, send: "", readMs: 1400, label: "mysql" };
  if (port === 5900) return { tls: false, send: "", readMs: 1400, label: "vnc" };
  if (port === 25 || port === 587) return { tls: false, send: "EHLO nyx.local\r\n", readMs: 1600, label: "smtp" };
  if ([21, 22, 23, 110, 143, 993, 995, 3389, 445, 139].includes(port)) return { tls, send: "", readMs: 1600, label: "banner" };
  return { tls: false, send: "\r\n", readMs: 1000, label: "generic" };
}

defineTool({
  id: "service_scan",
  label: "Service & banner scan",
  group: "network",
  brief: "Identify services on open ports with protocol-aware probes: HTTP titles, TLS certs, SSH/FTP/SMTP banners, Redis, Memcached.",
  description:
    "Probe a set of ports with protocol-aware payloads (HTTP GET, TLS handshake, SMTP EHLO, Redis PING/INFO, Memcached stats, Postgres SSLRequest, passive banners for SSH/FTP/MySQL/VNC) and fingerprint the running service, version banner, HTTP title and TLS certificate summary.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "Hostname or IP" },
      ports: { type: "string", description: "Preset or spec (default top20)" },
      timeout_ms: { type: "integer", description: "Read timeout per port ms (default 1600, max 6000)" },
      concurrency: { type: "integer", description: "Parallel probes (default 30, max 60)" },
    },
    required: ["target"],
  },
  timeoutMs: 120000,
  async execute(args) {
    const target = cleanHost(args.target);
    if (!target) throw new Error("target is required");
    const ip = await resolveHost(target);
    const timeoutMs = toInt(args.timeout_ms, 1600, 300, 6000);
    const concurrency = toInt(args.concurrency, 30, 1, 60);
    const spec = parsePortSpec(args.ports || "top20", { maxPorts: 256, defaultPreset: "top20" });
    const started = Date.now();
    const results = await runPool(spec.ports, concurrency, async (port) => {
      const probe = serviceProbe(port);
      const ex = await tcpExchange(ip, port, {
        tls: probe.tls,
        servername: isIp(target) ? undefined : target,
        send: probe.send || undefined,
        readMs: Math.min(timeoutMs, probe.readMs),
        connectMs: 6000,
        maxBytes: 32768,
      });
      if (!ex.connected) return null;
      let data = ex.data || "";
      if (port === 5432) {
        const first = data[0];
        data = first === "S" ? "PostgreSQL SSLRequest: server supports TLS" : first === "N" ? "PostgreSQL SSLRequest: server refused TLS" : data;
      }
      const banner = printable(data, 600);
      const service = guessService(port, data);
      const title = data.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 160);
      const entry = {
        port,
        service,
        probe: probe.label,
        banner: banner || undefined,
        title,
        elapsed_ms: ex.elapsedMs,
        tls: probe.tls ? { protocol: ex.protocol, cipher: ex.cipher } : undefined,
      };
      if (probe.tls) {
        try {
          const peer = await tlsPeerInfo(ip, port, { servername: isIp(target) ? undefined : target, timeoutMs: 5000 });
          entry.certificate = {
            subject: peer.subject?.CN,
            issuer: peer.issuer?.CN || peer.issuer?.O,
            valid_to: peer.valid_to,
            days_remaining: peer.days_remaining,
            sans: peer.subjectaltname.slice(0, 8),
            authorized: peer.authorized,
          };
        } catch { /* optional */ }
      }
      return entry;
    });
    const open = results.filter((r) => r.ok && r.value).map((r) => r.value).sort((a, b) => a.port - b.port);
    return {
      target,
      ip,
      ports_scanned: spec.ports.length,
      open_count: open.length,
      services: open,
      duration_ms: Date.now() - started,
    };
  },
});

/* -------------------------------- tcp_probe ------------------------------ */

defineTool({
  id: "tcp_probe",
  label: "Raw TCP/TLS probe",
  group: "network",
  brief: "Connect to host:port, optionally send text/hex/base64 payload, read raw response over TCP or TLS.",
  description:
    "Low-level TCP or TLS client for arbitrary protocols. Connects to host:port, sends an optional payload (utf8, hex or base64), reads the raw response for read_ms, and returns ASCII, hex and base64 views plus TLS protocol/cipher details. Supports SNI override, insecure TLS, waiting for close and max byte caps.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Hostname or IP" },
      port: { type: "integer", description: "TCP port (1-65535)" },
      tls: { type: "boolean", description: "Use TLS (default false)" },
      servername: { type: "string", description: "TLS SNI override" },
      send: { type: "string", description: "Data to send (respects encoding)" },
      encoding: { type: "string", enum: ["utf8", "hex", "base64"], description: "Encoding of send data (default utf8)" },
      read_ms: { type: "integer", description: "Idle read window ms (default 2500, max 20000)" },
      connect_ms: { type: "integer", description: "Connect timeout ms (default 8000, max 30000)" },
      max_bytes: { type: "integer", description: "Max response bytes (default 65536, max 524288)" },
      wait_for_close: { type: "boolean", description: "Keep reading until peer closes or read_ms elapses (default false)" },
    },
    required: ["host", "port"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 0, 0, 65535);
    if (port < 1) throw new Error("port must be 1-65535");
    let send = args.send;
    const encoding = String(args.encoding || "utf8").toLowerCase();
    if (send != null && send !== "") {
      if (encoding === "hex") {
        const clean = String(send).replace(/[^0-9a-f]/gi, "");
        if (clean.length % 2) throw new Error("hex payload must have an even number of digits");
        send = Buffer.from(clean, "hex");
      } else if (encoding === "base64") {
        send = Buffer.from(String(send), "base64");
      } else {
        send = String(send);
      }
    }
    const ex = await tcpExchange(host, port, {
      tls: args.tls === true,
      servername: args.servername || undefined,
      send,
      readMs: toInt(args.read_ms, 2500, 100, 20000),
      connectMs: toInt(args.connect_ms, 8000, 500, 30000),
      maxBytes: toInt(args.max_bytes, 65536, 64, 524288),
      waitForClose: args.wait_for_close === true,
    });
    const raw = ex.raw || Buffer.alloc(0);
    return {
      host,
      port,
      tls: args.tls === true,
      connected: ex.connected,
      error: ex.error,
      bytes: ex.bytes,
      elapsed_ms: ex.elapsedMs,
      closed_by_peer: ex.closedByPeer || undefined,
      tls_protocol: ex.protocol,
      tls_cipher: ex.cipher,
      data: printable(ex.data, 12000),
      data_base64: raw.length <= 8192 ? raw.toString("base64") : truncate(raw.subarray(0, 8192).toString("base64"), 11000),
      hex_preview: raw.subarray(0, 512).toString("hex"),
      truncated: raw.length > 8192,
    };
  },
});

/* -------------------------------- udp_probe ------------------------------ */

defineTool({
  id: "udp_probe",
  label: "UDP probe",
  group: "network",
  brief: "Send a UDP datagram (text/hex/base64) to host:port and collect raw responses.",
  description:
    "Send an arbitrary UDP datagram to a host and port and collect replies for timeout_ms. Accepts payload as utf8, hex or base64. Returns each response with source address, ASCII, hex and base64 views. Useful for DNS (handcrafted query), NTP, TFTP, SNMP, IKE, QUIC and other UDP services.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Hostname or IP" },
      port: { type: "integer", description: "UDP port" },
      payload: { type: "string", description: "Payload data (empty sends a zero-length datagram)" },
      encoding: { type: "string", enum: ["utf8", "hex", "base64"], description: "Payload encoding (default utf8)" },
      timeout_ms: { type: "integer", description: "Total wait for replies ms (default 2500, max 15000)" },
      max_responses: { type: "integer", description: "Stop after this many responses (default 4, max 20)" },
    },
    required: ["host", "port"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 0, 0, 65535);
    if (port < 1) throw new Error("port must be 1-65535");
    const ip = await resolveHost(host);
    const encoding = String(args.encoding || "utf8").toLowerCase();
    let payload;
    if (!args.payload) payload = Buffer.alloc(0);
    else if (encoding === "hex") payload = Buffer.from(String(args.payload).replace(/[^0-9a-f]/gi, ""), "hex");
    else if (encoding === "base64") payload = Buffer.from(String(args.payload), "base64");
    else payload = Buffer.from(String(args.payload), "utf8");
    const timeoutMs = toInt(args.timeout_ms, 2500, 200, 15000);
    const maxResponses = toInt(args.max_responses, 4, 1, 20);
    const type = net.isIPv6(ip) ? "udp6" : "udp4";
    const socket = dgram.createSocket(type);
    const responses = [];
    const started = Date.now();
    return new Promise((resolve, reject) => {
      let done = false;
      const finish = (error) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try { socket.close(); } catch { /* noop */ }
        if (error && !responses.length) reject(error);
        else resolve({ host, ip, port, payload_bytes: payload.length, responses, elapsed_ms: Date.now() - started, error: error ? errMessage(error) : undefined });
      };
      const timer = setTimeout(() => finish(null), timeoutMs);
      socket.on("message", (msg, rinfo) => {
        responses.push({
          from: `${rinfo.address}:${rinfo.port}`,
          bytes: msg.length,
          ascii: printable(msg.toString("utf8"), 2000),
          hex: msg.subarray(0, 256).toString("hex"),
          base64: msg.toString("base64"),
          after_ms: Date.now() - started,
        });
        if (responses.length >= maxResponses) finish(null);
      });
      socket.on("error", (e) => finish(new Error(`UDP socket error: ${e.code || e.message}`)));
      socket.send(payload, port, ip, (e) => {
        if (e) finish(new Error(`UDP send failed: ${e.code || e.message}`));
      });
    });
  },
});

/* ------------------------------- http_request ---------------------------- */

defineTool({
  id: "http_request",
  label: "Raw HTTP request",
  group: "web",
  brief: "Full-control HTTP request: custom method, headers, body, redirects, insecure TLS; returns status, headers, cookies, body.",
  description:
    "Make an arbitrary HTTP(S) request with full control over method, headers, body, redirect following and TLS verification. Returns status code, all response headers, Set-Cookie headers, redirect chain, timing, byte count and response body (with binary handling). Core building block for testing APIs and unusual endpoints.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL" },
      method: { type: "string", description: "HTTP method (default GET)" },
      headers: { type: "object", description: "Request headers as a JSON object" },
      body: { type: "string", description: "Request body string" },
      follow_redirects: { type: "boolean", description: "Follow redirects (default true)" },
      max_redirects: { type: "integer", description: "Max redirects (default 5, max 15)" },
      insecure: { type: "boolean", description: "Skip TLS certificate verification (default false)" },
      timeout_ms: { type: "integer", description: "Timeout ms (default 20000, max 60000)" },
      max_bytes: { type: "integer", description: "Max response bytes to read (default 500000)" },
    },
    required: ["url"],
  },
  timeoutMs: 70000,
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const method = String(args.method || "GET").toUpperCase();
    if (!/^[A-Z][A-Z0-9_-]{0,15}$/.test(method)) throw new Error("invalid HTTP method");
    let headers = {};
    if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
      for (const [k, v] of Object.entries(args.headers)) {
        if (v != null && /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(k)) headers[k] = String(v);
      }
    }
    const res = await httpRequest(url, {
      method,
      headers,
      body: args.body != null && args.body !== "" ? String(args.body) : null,
      followRedirects: args.follow_redirects !== false,
      maxRedirects: toInt(args.max_redirects, 5, 0, 15),
      insecure: args.insecure === true,
      timeoutMs: toInt(args.timeout_ms, 20000, 1000, 60000),
      maxBytes: toInt(args.max_bytes, 500000, 256, 3_000_000),
    });
    const ct = String(res.headers["content-type"] || "");
    const textual = /text|json|xml|javascript|html|urlencoded|graphql/i.test(ct) || !ct;
    return {
      url,
      method,
      final_url: res.finalUrl,
      status: res.status,
      status_text: res.statusText,
      elapsed_ms: res.totalMs,
      redirects: res.redirects,
      headers: res.headers,
      set_cookies: res.setCookies,
      content_type: ct || undefined,
      bytes: res.bytes,
      truncated: res.bytes >= toInt(args.max_bytes, 500000, 256, 3_000_000),
      body: textual ? truncate(res.body, 20000) : undefined,
      body_base64: textual ? undefined : res.bodyBuffer.subarray(0, 6000).toString("base64"),
      body_preview: textual ? undefined : bodyPreview(res.body, 400),
    };
  },
});

/* ------------------------------- http_methods ---------------------------- */

defineTool({
  id: "http_methods",
  label: "HTTP methods audit",
  group: "web",
  brief: "Probe a URL with GET, HEAD, OPTIONS, POST, PUT, DELETE, PATCH, TRACE, PROPFIND, CONNECT; flag risky allowed methods.",
  description:
    "Send each HTTP method to a URL and record status code, Allow header, content length, type and timing. Determines supported methods from OPTIONS/Allow and server behavior, flags write methods (PUT/DELETE/PATCH) that succeed or redirect and TRACE returning 200 (Cross-Site Tracing).",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL" },
      methods: { type: "string", description: "Optional comma-separated methods to test" },
      timeout_ms: { type: "integer", description: "Per-method timeout ms (default 12000, max 30000)" },
    },
    required: ["url"],
  },
  timeoutMs: 110000,
  async execute(args) {
    const url = normalizeUrl(args.url).toString();
    const all = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH", "TRACE", "PROPFIND", "CONNECT"];
    const methods = args.methods
      ? unique(String(args.methods).toUpperCase().split(/[,\s]+/).filter((m) => /^[A-Z][A-Z0-9_-]{0,15}$/.test(m)))
      : all;
    if (!methods.length) throw new Error("no valid methods");
    const timeoutMs = toInt(args.timeout_ms, 12000, 1000, 30000);
    const results = await runPool(methods, 4, async (m) => {
      try {
        const res = await httpRequest(url, { method: m, followRedirects: false, timeoutMs, maxBytes: 30000 });
        return {
          method: m,
          status: res.status,
          allow: res.headers.allow,
          content_type: res.headers["content-type"],
          content_length: res.headers["content-length"],
          location: res.headers.location,
          server: res.headers.server,
          elapsed_ms: res.totalMs,
        };
      } catch (e) {
        return { method: m, error: errMessage(e) };
      }
    });
    const rows = results.map((r) => r.value).filter(Boolean);
    const allowHeader = rows.find((r) => r.allow)?.allow;
    const advertised = allowHeader ? allowHeader.toUpperCase().split(/[,\s]+/).filter(Boolean) : [];
    for (const r of rows) if (r.allow) advertised.push(...r.allow.toUpperCase().split(/[,\s]+/).filter(Boolean));
    const findings = [];
    for (const r of rows) {
      if (["PUT", "DELETE", "PATCH"].includes(r.method) && r.status >= 200 && r.status < 400) {
        findings.push({ severity: "medium", method: r.method, status: r.status, issue: `${r.method} appears accepted (HTTP ${r.status})` });
      }
      if (r.method === "TRACE" && r.status === 200) findings.push({ severity: "medium", method: "TRACE", issue: "TRACE returns 200 — Cross-Site Tracing risk" });
      if (r.method === "CONNECT" && r.status >= 200 && r.status < 300) findings.push({ severity: "high", method: "CONNECT", issue: "CONNECT succeeded — proxy behavior" });
      if (r.method === "PROPFIND" && r.status === 207) findings.push({ severity: "medium", method: "PROPFIND", issue: "WebDAV PROPFIND enabled (207 Multi-Status)" });
    }
    return {
      url,
      allowed_from_headers: unique(advertised),
      tested: rows.length,
      methods: rows,
      findings,
    };
  },
});

/* ------------------------------ host_discovery --------------------------- */

function parseCidrTargets(input) {
  const raw = String(input || "").trim();
  if (!raw) throw new Error("cidr is required");
  const out = [];
  for (const part of raw.split(/[,\s]+/).filter(Boolean)) {
    if (part.includes("/")) {
      const [base, bitsStr] = part.split("/");
      const bits = Number(bitsStr);
      if (!isIpv4(base) || !Number.isInteger(bits) || bits < 24 || bits > 32) {
        throw new Error(`IPv4 CIDR must be /24 to /32: ${part}`);
      }
      const baseNum = base.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
      const count = 2 ** (32 - bits);
      const hostBits = bits === 32 ? 0 : bits === 31 ? 1 : 2;
      for (let i = bits >= 31 ? 0 : 1; i < count - (bits >= 31 ? 0 : 1); i++) {
        const n = (baseNum + i) >>> 0;
        out.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
      }
    } else if (isIpv4(part)) {
      out.push(part);
    } else {
      throw new Error(`invalid target: ${part}`);
    }
  }
  return unique(out).slice(0, 256);
}

defineTool({
  id: "host_discovery",
  label: "Host discovery sweep",
  group: "network",
  brief: "Find live hosts in an IPv4 /24 (or IP list) by probing common TCP ports, with optional reverse DNS.",
  description:
    "TCP-based host discovery for a /24 (max 256 addresses) or comma-separated IPs. Probes a list of common ports on each address concurrently and reports live hosts with their open ports, optionally with PTR records. Works without raw sockets/ICMP privileges.",
  parameters: {
    type: "object",
    properties: {
      cidr: { type: "string", description: "IPv4 CIDR (/24-/32) or comma-separated IPs, e.g. 192.168.1.0/24" },
      ports: { type: "string", description: "Ports to probe (default '80,443,22,445,3389,8080,21,25,3306,5432,6379,9200')" },
      timeout_ms: { type: "integer", description: "Per-port timeout ms (default 800, max 5000)" },
      concurrency: { type: "integer", description: "Hosts checked in parallel (default 96, max 200)" },
      resolve_ptr: { type: "boolean", description: "Resolve PTR for live hosts (default false)" },
    },
    required: ["cidr"],
  },
  timeoutMs: 120000,
  async execute(args) {
    const ips = parseCidrTargets(args.cidr);
    const spec = parsePortSpec(args.ports || "80,443,22,445,3389,8080,21,25,3306,5432,6379,9200", { maxPorts: 32 });
    const timeoutMs = toInt(args.timeout_ms, 800, 100, 5000);
    const concurrency = toInt(args.concurrency, 96, 1, 200);
    const started = Date.now();
    const results = await runPool(ips, concurrency, async (ip) => {
      const checks = await Promise.all(
        spec.ports.map(async (port) => {
          const r = await tcpConnect(ip, port, timeoutMs);
          return r.open ? { port, ms: r.ms } : null;
        })
      );
      const open = checks.filter(Boolean).sort((a, b) => a.port - b.port);
      if (!open.length) return null;
      const host = { ip, open_ports: open.map((o) => o.port) };
      if (args.resolve_ptr === true) {
        host.ptr = await dns.reverse(ip).catch(() => []);
      }
      return host;
    });
    const hosts = results.filter((r) => r.ok && r.value).map((r) => r.value);
    return {
      targets: ips.length,
      ports_probed: spec.ports.length,
      live_count: hosts.length,
      live_hosts: hosts,
      duration_ms: Date.now() - started,
    };
  },
});

/* ------------------------------- proxy audit ----------------------------- */

function socks5Check(proxyHost, proxyPort, targetHost, targetPort, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    let stage = "greeting";
    let buf = Buffer.alloc(0);
    const sock = net.connect({ host: proxyHost, port: proxyPort });
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch { /* noop */ }
      resolve(value);
    };
    const timer = setTimeout(() => finish({ open: stage !== "greeting", auth_required: false, detail: `timeout in ${stage}` }), timeoutMs);
    sock.once("connect", () => sock.write(Buffer.from([5, 1, 0])));
    sock.once("error", (e) => finish({ open: false, error: e.code || e.message }));
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === "greeting") {
        if (buf.length < 2) return;
        if (buf[0] !== 5) return finish({ open: false, detail: "not a SOCKS5 proxy" });
        if (buf[1] === 0xff) return finish({ open: true, auth_required: true, detail: "SOCKS5 proxy requires authentication" });
        if (buf[1] !== 0) return finish({ open: true, auth_required: true, methods: [...buf.subarray(0, 2)], detail: "SOCKS5 no-auth not offered" });
        stage = "connect";
        const hostBuf = Buffer.from(targetHost, "utf8");
        const req = Buffer.concat([Buffer.from([5, 1, 0, 3, hostBuf.length]), hostBuf, Buffer.from([(targetPort >> 8) & 255, targetPort & 255])]);
        buf = Buffer.alloc(0);
        sock.write(req);
        return;
      }
      if (stage === "connect") {
        if (buf.length < 2) return;
        if (buf[1] === 0) return finish({ open: true, auth_required: false, connect_ok: true, detail: `SOCKS5 no-auth; tunnel to ${targetHost}:${targetPort} established` });
        return finish({ open: true, auth_required: false, connect_ok: false, reply_code: buf[1], detail: `SOCKS5 CONNECT failed with reply code ${buf[1]}` });
      }
    });
  });
}

defineTool({
  id: "proxy_audit",
  label: "Open proxy check",
  group: "network",
  brief: "Test whether a host:port is an open HTTP proxy or SOCKS5 proxy without authentication.",
  description:
    "Test a suspected proxy at host:port. For HTTP proxies it sends an absolute-URI GET for a target URL and checks whether the response comes from the target; for SOCKS5 it performs the greeting and CONNECT handshake for target_host:target_port. Reports proxy type, whether it is open without auth, and details.",
  parameters: {
    type: "object",
    properties: {
      proxy: { type: "string", description: "Proxy host:port (e.g. 1.2.3.4:8080 or 1.2.3.4:1080)" },
      target_url: { type: "string", description: "HTTP URL for the HTTP-proxy test (default http://example.com/)" },
      target_host: { type: "string", description: "Target host for SOCKS5 CONNECT test (default example.com)" },
      target_port: { type: "integer", description: "Target port for SOCKS5 CONNECT test (default 80)" },
      timeout_ms: { type: "integer", description: "Timeout ms (default 8000, max 20000)" },
    },
    required: ["proxy"],
  },
  timeoutMs: 40000,
  async execute(args) {
    const raw = String(args.proxy || "").trim().replace(/^[a-z0-9]+:\/\//i, "").split("/")[0];
    const m = raw.match(/^\[?([^\]]+?)\]?:(\d+)$/);
    if (!m) throw new Error("proxy must be host:port");
    const proxyHost = m[1];
    const proxyPort = Number(m[2]);
    if (proxyPort < 1 || proxyPort > 65535) throw new Error("invalid proxy port");
    const timeoutMs = toInt(args.timeout_ms, 8000, 1000, 20000);
    const targetUrl = normalizeUrl(args.target_url || "http://example.com/");
    const targetHost = cleanHost(args.target_host || "example.com");
    const targetPort = toInt(args.target_port, 80, 1, 65535);
    const ip = await resolveHost(proxyHost);
    const httpRes = await tcpExchange(ip, proxyPort, {
      send: `GET ${targetUrl.toString()} HTTP/1.1\r\nHost: ${targetUrl.host}\r\nUser-Agent: nyx-proxy-check\r\nConnection: close\r\n\r\n`,
      readMs: Math.min(timeoutMs, 5000),
      connectMs: timeoutMs,
      maxBytes: 65536,
    });
    const httpText = httpRes.data || "";
    const httpStatus = httpText.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/)?.[1];
    const proxyVia = headerValue(parseRawHeaders(httpText), "via") || headerValue(parseRawHeaders(httpText), "x-proxy");
    const httpLooksLikeTarget = !!httpStatus && /example|iana|html/i.test(httpText) && !/proxy authentication required|407/i.test(httpText.slice(0, 300));
    const httpOpen = !!httpStatus && Number(httpStatus) >= 200 && Number(httpStatus) < 400 && httpLooksLikeTarget;
    const socks = await socks5Check(ip, proxyPort, targetHost, targetPort, Math.min(timeoutMs, 7000));
    const verdict = httpOpen ? "open_http_proxy" : socks.open && socks.connect_ok ? "open_socks5_proxy" : socks.open && socks.auth_required ? "socks5_auth_required" : socks.open ? "socks5_limited" : "not_open_proxy";
    return {
      proxy: `${proxyHost}:${proxyPort}`,
      ip,
      verdict,
      open: httpOpen || (!!socks.open && !!socks.connect_ok),
      http_proxy: { responded: !!httpStatus, status: httpStatus, via: proxyVia, open: httpOpen, preview: printable(httpText, 300) },
      socks5: socks,
      target_url: targetUrl.toString(),
    };
  },
});

function parseRawHeaders(text) {
  const head = String(text || "").split(/\r?\n\r?\n/)[0] || "";
  const headers = {};
  for (const line of head.split(/\r?\n/).slice(1)) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  return headers;
}
