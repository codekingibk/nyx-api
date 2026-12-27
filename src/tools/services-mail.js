import dgram from "node:dgram";
import dns from "node:dns/promises";
import { defineTool } from "../registry.js";
import { scriptedExchange } from "../lib/session.js";
import { cleanHost, isIp, toInt, truncate, unique } from "../lib/util.js";

/* -------------------------------- smtp_audit ------------------------------ */

function parseSmtpFeatures(ehloText) {
  const lines = String(ehloText || "").split(/\r?\n/).map((l) => l.replace(/^\d{3}[- ]/, "").trim()).filter(Boolean);
  const features = [];
  for (const l of lines) {
    if (/^250[- ]?/.test(l) || /^\d{3}[- ]/.test(l)) continue;
    if (/^(PIPELINING|SIZE|VRFY|ETRN|ENHANCEDSTATUSCODES|8BITMIME|DSN|SMTPUTF8|CHUNKING|BINARYMIME|STARTTLS|AUTH|HELP)$/i.test(l.split(/\s+/)[0])) features.push(l);
    else if (/^(STARTTLS|AUTH|SIZE|PIPELINING|VRFY|EXPN|DSN|ETRN|ENHANCEDSTATUSCODES|8BITMIME|SMTPUTF8|CHUNKING)$/i.test(l)) features.push(l);
  }
  // map-style EHLO lines like "STARTTLS" or "AUTH PLAIN LOGIN" or "SIZE 10240000"
  const feats = new Set();
  const auth = [];
  let size = null;
  for (const l of lines) {
    const t = l.split(/\s+/)[0].toUpperCase();
    if (t === "AUTH") { feats.add("AUTH"); for (const m of l.split(/\s+/).slice(1)) auth.push(m.toUpperCase()); }
    else if (["STARTTLS", "PIPELINING", "VRFY", "EXPN", "DSN", "ETRN", "ENHANCEDSTATUSCODES", "8BITMIME", "SMTPUTF8", "CHUNKING", "BINARYMIME", "HELP", "SIZE"].includes(t)) feats.add(t);
    if (t === "SIZE" && l.split(/\s+/)[1]) size = Number(l.split(/\s+/)[1]);
  }
  return { features: Array.from(feats), auth_mechanisms: unique(auth), size_limit: size, raw_lines: lines };
}

defineTool({
  id: "smtp_audit",
  label: "SMTP banner, relay & TLS audit",
  group: "services",
  brief: "Grab SMTP banner, EHLO feature list (STARTTLS, AUTH), test unauthenticated open relay via RCPT TO without sending data.",
  description:
    "Connect to an SMTP server and audit it with real protocol commands: read the 220 banner, send EHLO, parse extensions (STARTTLS, AUTH mechanisms, SIZE, PIPELINING, VRFY, EXPN, 8BITMIME, SMTPUTF8), optionally test VRFY, then test for an open relay by sending MAIL FROM:<nyx-relay-test@example.com> and RCPT TO:<relay_to> without credentials and without sending DATA (no message is delivered), followed by RSET and QUIT. Reports banner/software, extension list, STARTTLS/AUTH presence, relay verdict (250 to external RCPT = open relay) and per-command responses.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "SMTP host" },
      port: { type: "integer", description: "SMTP port (default 25)" },
      relay_to: { type: "string", description: "External recipient used for the relay test (default nyx-relay-test@example.com)" },
      test_relay: { type: "boolean", description: "Run the MAIL FROM/RCPT TO relay test (default true; no DATA is sent)" },
      verify_user: { type: "string", description: "Optional username to test with VRFY" },
      timeout_ms: { type: "integer", description: "Per-step timeout ms (default 4500, max 12000)" },
    },
    required: ["host"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 25, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 4500, 1500, 12000);
    const relayTo = String(args.relay_to || "nyx-relay-test@example.com").replace(/[<>\r\n]/g, "");
    const steps = [{ label: "banner", waitFor: /^220[\s-]/m, timeoutMs }];
    steps.push({ label: "EHLO", send: "EHLO nyx-audit.local\r\n", waitFor: /^250[\s-]/m, timeoutMs });
    if (args.verify_user) steps.push({ label: "VRFY", send: `VRFY ${String(args.verify_user).replace(/[\r\n]/g, "")}\r\n`, waitFor: /^\d{3}[\s-]/m, timeoutMs });
    if (args.test_relay !== false) {
      steps.push({ label: "MAIL FROM", send: "MAIL FROM:<nyx-relay-test@example.com>\r\n", waitFor: /^\d{3}[\s-]/m, timeoutMs });
      steps.push({ label: "RCPT TO", send: `RCPT TO:<${relayTo}>\r\n`, waitFor: /^\d{3}[\s-]/m, timeoutMs });
    }
    steps.push({ label: "RSET", send: "RSET\r\n", waitFor: /^\d{3}[\s-]/m, timeoutMs: 2500 });
    steps.push({ label: "QUIT", send: "QUIT\r\n", waitFor: /^221/m, timeoutMs: 2000 });
    const ex = await scriptedExchange(host, port, { steps, finalReadMs: 300, defaultTimeoutMs: timeoutMs, connectMs: 8000 });
    if (!ex.connected && !ex.bytes) throw new Error(`could not connect to ${host}:${port}: ${ex.error || "no response"}`);
    const byStep = {};
    for (const t of ex.transcript) byStep[t.label] = (t.received || "").trim();
    const banner = byStep.banner || "";
    const ehloText = byStep.EHLO || "";
    const parsed = parseSmtpFeatures(ehloText);
    const mailRes = byStep["MAIL FROM"] || "";
    const rcptRes = byStep["RCPT TO"] || "";
    const relayAccepted = /^250[\s-]/m.test(mailRes) && /^250[\s-]/m.test(rcptRes);
    const relayRejected = /^5\d\d/m.test(rcptRes) || /^5\d\d/m.test(mailRes) || /^4\d\d/m.test(rcptRes);
    const findings = [];
    if (!/^220/m.test(banner)) findings.push({ severity: "info", issue: `Target did not greet with SMTP 220 (first response: ${truncate(banner.replace(/\r?\n/g, " | "), 160) || "none"})` });
    else findings.push({ severity: "info", issue: `SMTP banner: ${truncate(banner.split(/\r?\n/)[0], 200)}` });
    if (args.test_relay !== false) {
      if (relayAccepted) findings.push({ severity: "critical", issue: `Open relay: unauthenticated RCPT TO:<${relayTo}> accepted (MAIL: ${mailRes.split(/\r?\n/)[0]}; RCPT: ${rcptRes.split(/\r?\n/)[0]}) — no DATA was sent` });
      else if (relayRejected) findings.push({ severity: "info", issue: `Relay test rejected: ${truncate((rcptRes || mailRes).split(/\r?\n/)[0], 160)}` });
    }
    if (parsed.features.includes("STARTTLS")) findings.push({ severity: "info", issue: "STARTTLS supported" });
    else if (/^220/m.test(banner)) findings.push({ severity: "medium", issue: "STARTTLS not advertised — SMTP session is plaintext (credentials/auth susceptible to MITM)" });
    if (parsed.features.includes("VRFY")) findings.push({ severity: "low", issue: "VRFY command advertised (user enumeration)" });
    if (parsed.features.includes("EXPN")) findings.push({ severity: "low", issue: "EXPN command advertised (mailing list expansion)" });
    if (parsed.auth_mechanisms.length) findings.push({ severity: "info", issue: `AUTH mechanisms advertised: ${parsed.auth_mechanisms.join(", ")}${parsed.auth_mechanisms.some((m) => m === "LOGIN" || m === "PLAIN") && !parsed.features.includes("STARTTLS") ? " (PLAIN/LOGIN over plaintext)" : ""}` });
    return {
      host,
      port,
      connected: ex.connected,
      banner: truncate(banner, 500),
      software: banner.match(/^220[\s-]([^\r\n]+)/)?.[1],
      ehlo_response: truncate(ehloText, 1200),
      features: parsed.features,
      auth_mechanisms: parsed.auth_mechanisms,
      size_limit: parsed.size_limit,
      starttls: parsed.features.includes("STARTTLS"),
      vrfy_response: byStep.VRFY ? truncate(byStep.VRFY, 300) : undefined,
      relay_test: args.test_relay === false ? { skipped: true } : { relay_to: relayTo, mail_from: truncate(mailRes, 200), rcpt_to: truncate(rcptRes, 200), accepted: relayAccepted, rejected: relayRejected, verdict: relayAccepted ? "open_relay" : relayRejected ? "relay_denied" : "inconclusive" },
      transcript: ex.transcript.map((t) => ({ step: t.label, sent: t.sent, received: truncate(t.received, 800) })),
      findings,
    };
  },
});

/* -------------------------------- snmp_audit ------------------------------ */

function berLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function berTlv(tag, content) {
  const c = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), berLen(c.length), c]);
}
function berInt(n) {
  if (n === 0) return berTlv(0x02, Buffer.from([0]));
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return berTlv(0x02, Buffer.from(bytes));
}
function berOid(oid) {
  const arcs = String(oid).split(".").map(Number);
  const out = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    if (arc < 128) out.push(arc);
    else {
      const stack = [];
      let v = arc;
      stack.unshift(v & 0x7f);
      v >>= 7;
      while (v > 0) { stack.unshift((v & 0x7f) | 0x80); v >>= 7; }
      out.push(...stack);
    }
  }
  return berTlv(0x06, Buffer.from(out));
}
function berOctet(str) {
  return berTlv(0x04, Buffer.from(String(str), "utf8"));
}
function buildSnmpGet(community, oids, version = 1) {
  const reqId = Math.floor(Math.random() * 0x7fffffff) + 1;
  const vbs = oids.map((oid) => berTlv(0x30, Buffer.concat([berOid(oid), berTlv(0x05, Buffer.alloc(0))])));
  const vbList = berTlv(0x30, Buffer.concat(vbs));
  const pdu = berTlv(0xa0, Buffer.concat([berInt(reqId), berInt(0), berInt(0), vbList]));
  const msg = berTlv(0x30, Buffer.concat([berInt(version === 0 ? 0 : 1), berOctet(community), pdu]));
  return { packet: msg, reqId };
}
function parseBer(buf, offset = 0) {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset];
  let len = buf[offset + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[offset + 2 + i];
    hdr += n;
  }
  const start = offset + hdr;
  const end = start + len;
  if (end > buf.length) return null;
  const node = { tag, start, end, content: buf.subarray(start, end) };
  if (tag === 0x30 || tag === 0xa0 || tag === 0xa1 || tag === 0xa2 || tag === 0x31) {
    node.children = [];
    let p = start;
    while (p < end) {
      const ch = parseBer(buf, p);
      if (!ch) break;
      node.children.push(ch);
      p = ch.end;
    }
  }
  return node;
}
function decodeOid(buf) {
  if (!buf.length) return "";
  const arcs = [Math.floor(buf[0] / 40), buf[0] % 40];
  let val = 0;
  for (let i = 1; i < buf.length; i++) {
    val = val * 128 + (buf[i] & 0x7f);
    if (!(buf[i] & 0x80)) { arcs.push(val); val = 0; }
  }
  return arcs.join(".");
}
function decodeValue(node) {
  if (!node) return null;
  const c = node.content;
  switch (node.tag) {
    case 0x04: return c.toString("utf8").replace(/\u0000+$/g, "");
    case 0x02: { let v = 0; for (const b of c) v = v * 256 + b; return v; }
    case 0x06: return decodeOid(c);
    case 0x41: return Number(c[0] || 0);
    case 0x43: return Number(c.readUIntBE(0, Math.min(4, c.length)));
    case 0x05: return null;
    case 0x80: return "noSuchObject";
    case 0x81: return "noSuchInstance";
    case 0x82: return "endOfMibView";
    default: return `0x${c.toString("hex").slice(0, 60)}`;
  }
}
function parseSnmpResponse(buf, reqId) {
  let root;
  try { root = parseBer(buf); } catch { return null; }
  if (!root || root.tag !== 0x30 || !root.children || root.children.length < 3) return null;
  const [ver, comm, pdu] = root.children;
  if (pdu.tag !== 0xa2 || !pdu.children || pdu.children.length < 4) return null;
  const [rid, errStatus, errIndex, vbList] = pdu.children;
  const responseReqId = decodeValue(rid);
  if (reqId != null && responseReqId !== reqId) return null;
  const varbinds = [];
  for (const vb of vbList.children || []) {
    if (!vb.children || vb.children.length < 2) continue;
    varbinds.push({ oid: decodeOid(vb.children[0].content), value: decodeValue(vb.children[1]), type: `0x${vb.children[1].tag.toString(16)}` });
  }
  return { version: decodeValue(ver), community: comm.content.toString("utf8"), error_status: decodeValue(errStatus), error_index: decodeValue(errIndex), varbinds };
}
function udpQuery(ip, port, packet, reqId, timeoutMs) {
  return new Promise((resolve) => {
    const type = net.isIPv6(ip) ? "udp6" : "udp4";
    const sock = dgram.createSocket(type);
    let done = false;
    const finish = (v) => { if (done) return; done = true; clearTimeout(timer); try { sock.close(); } catch { /* noop */ } resolve(v); };
    const timer = setTimeout(() => finish(null), timeoutMs);
    sock.on("message", (msg) => {
      const parsed = parseSnmpResponse(msg, reqId);
      if (parsed) finish(parsed);
    });
    sock.on("error", () => finish(null));
    sock.send(packet, port, ip, () => {});
  });
}

import net from "node:net";

const SNMP_OIDS = [
  { oid: "1.3.6.1.2.1.1.1.0", name: "sysDescr" },
  { oid: "1.3.6.1.2.1.1.2.0", name: "sysObjectID" },
  { oid: "1.3.6.1.2.1.1.3.0", name: "sysUpTime" },
  { oid: "1.3.6.1.2.1.1.4.0", name: "sysContact" },
  { oid: "1.3.6.1.2.1.1.5.0", name: "sysName" },
  { oid: "1.3.6.1.2.1.1.6.0", name: "sysLocation" },
  { oid: "1.3.6.1.2.1.1.7.0", name: "sysServices" },
];

defineTool({
  id: "snmp_audit",
  label: "SNMP community & system audit",
  group: "services",
  brief: "Query SNMPv1/v2c system group with common community strings to find valid communities and leak sysDescr/sysName/sysLocation.",
  description:
    "Send real BER-encoded SNMP GET requests (v2c, optionally v1) for the standard system group (sysDescr, sysObjectID, sysUpTime, sysContact, sysName, sysLocation, sysServices) to host:161 using a list of candidate community strings (default: public, private, community, admin, router, switch, snmp, cisco, internal, monitor, readonly). Reports which communities are valid, the decoded system values, uptime, device fingerprints from sysDescr, and flags default/readable community strings. GET only — no SET requests are sent.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "SNMP agent host" },
      port: { type: "integer", description: "SNMP UDP port (default 161)" },
      communities: { type: "string", description: "Optional comma-separated community candidates" },
      version: { type: "integer", enum: [1, 2], description: "SNMP version: 2 (v2c, default) or 1 (v1)" },
      timeout_ms: { type: "integer", description: "Per-query timeout ms (default 2500, max 8000)" },
    },
    required: ["host"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 161, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 2500, 600, 8000);
    const version = args.version === 1 ? 1 : 2;
    const ip = isIp(host) ? host : (await dns.lookup(host)).address;
    const candidates = String(args.communities || "public,private,community,admin,router,switch,snmp,cisco,internal,monitor,readonly")
      .split(/[,\s]+/).map((s) => s.trim()).filter(Boolean).slice(0, 20);
    const valid = [];
    const attempts = [];
    for (const community of candidates) {
      const { packet, reqId } = buildSnmpGet(community, SNMP_OIDS.map((o) => o.oid), version);
      let resp = await udpQuery(ip, port, packet, reqId, timeoutMs);
      if (!resp) resp = await udpQuery(ip, port, packet, reqId, timeoutMs);
      if (resp) {
        attempts.push({ community, responded: true });
        const sys = {};
        for (const vb of resp.varbinds) {
          const meta = SNMP_OIDS.find((o) => o.oid === vb.oid);
          if (meta) sys[meta.name] = vb.value;
        }
        const v = { community, returned_community: resp.community, version: resp.version, error_status: resp.error_status, system: sys };
        if (resp.error_status === 0 && Object.values(sys).some((x) => x != null && x !== "noSuchObject" && x !== "noSuchInstance")) valid.push(v);
        else if (resp.error_status === 2) v.note = "noSuchName (v1) — community accepted but OID not available";
        else valid.push(v);
      } else attempts.push({ community, responded: false });
    }
    const findings = [];
    const primary = valid[0];
    if (primary) {
      const sys = primary.system || {};
      const isDefault = ["public", "private"].includes(primary.community);
      findings.push({ severity: isDefault ? "high" : "medium", issue: `SNMP community "${primary.community}" is valid${isDefault ? " (default community string)" : ""} — system group readable` });
      if (sys.sysDescr) {
        findings.push({ severity: "medium", issue: `sysDescr: ${truncate(String(sys.sysDescr), 200)}` });
        if (/cisco|ios|nx-os|asa|juniper|fortinet|palo alto|linux|windows|vmware|apc|hp|aruba|mikrotik/i.test(String(sys.sysDescr))) findings.push({ severity: "info", issue: `Device fingerprint: ${String(sys.sysDescr).match(/cisco|ios|nx-os|asa|juniper|fortinet|palo alto|linux|windows|vmware|apc|hp|aruba|mikrotik/i)[0]}` });
      }
      if (sys.sysContact || sys.sysLocation) findings.push({ severity: "low", issue: `Contact/location exposed: ${truncate(`${sys.sysContact || ""} / ${sys.sysLocation || ""}`, 160)}` });
      if (sys.sysName) findings.push({ severity: "info", issue: `sysName: ${truncate(String(sys.sysName), 120)}` });
      if (/private/i.test(primary.community)) findings.push({ severity: "critical", issue: "Community \"private\" is valid — read-write community may allow SNMP SET configuration changes (eval SET only with explicit scope)" });
    } else {
      findings.push({ severity: "info", issue: `No response for ${candidates.length} community candidate(s) — SNMP may be filtered, ACL-restricted, or using a non-guessed community` });
    }
    return {
      host,
      ip,
      port,
      version,
      communities_tested: candidates,
      valid_communities: valid.map((v) => v.community),
      system: primary?.system,
      primary_result: primary,
      all_valid: valid,
      attempts,
      findings,
      note: "GET requests only; no SET (write) requests were sent.",
    };
  },
});
