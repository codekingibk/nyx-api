import net from "node:net";
import crypto from "node:crypto";
import { defineTool } from "../registry.js";
import { cleanHost, toInt, truncate } from "../lib/util.js";

function sha1(...bufs) {
  const h = crypto.createHash("sha1");
  for (const b of bufs) h.update(b);
  return h.digest();
}

function sha256(...bufs) {
  const h = crypto.createHash("sha256");
  for (const b of bufs) h.update(b);
  return h.digest();
}

function xorBuf(a, b) {
  const out = Buffer.alloc(Math.min(a.length, b.length));
  for (let i = 0; i < out.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function mysqlNativeToken(password, scramble) {
  if (!password) return Buffer.alloc(0);
  const stage1 = sha1(Buffer.from(password, "utf8"));
  const stage2 = sha1(stage1);
  const mix = sha1(scramble, stage2);
  return xorBuf(stage1, mix);
}

function cachingSha2Token(password, scramble) {
  if (!password) return Buffer.alloc(0);
  const p1 = sha256(Buffer.from(password, "utf8"));
  const p2 = sha256(p1);
  const p3 = sha256(p2, scramble);
  return xorBuf(p1, p3);
}

function parseHandshake(payload) {
  let off = 0;
  const proto = payload[off++];
  let end = payload.indexOf(0, off);
  const serverVersion = payload.subarray(off, end).toString("latin1");
  off = end + 1;
  const threadId = payload.readUInt32LE(off); off += 4;
  const salt1 = payload.subarray(off, off + 8); off += 8;
  off += 1; // filler
  const capLow = payload.readUInt16LE(off); off += 2;
  let charset = 0, status = 0, capHigh = 0, authLen = 0, salt2 = Buffer.alloc(0), authPlugin = "";
  if (off + 13 <= payload.length) {
    charset = payload[off]; off += 1;
    status = payload.readUInt16LE(off); off += 2;
    capHigh = payload.readUInt16LE(off); off += 2;
    authLen = payload[off]; off += 1;
    off += 10; // reserved
    const salt2Len = Math.max(13, authLen - 8 - 1);
    if (off + salt2Len <= payload.length) {
      salt2 = payload.subarray(off, off + Math.min(12, salt2Len));
      off += salt2Len;
    }
    if (off < payload.length) {
      let e = payload.indexOf(0, off);
      if (e < 0) e = payload.length;
      authPlugin = payload.subarray(off, e).toString("latin1");
    }
  }
  const capabilities = capLow | (capHigh << 16);
  let scramble = Buffer.concat([salt1, salt2]);
  // strip trailing NUL byte commonly appended to the scramble
  while (scramble.length && scramble[scramble.length - 1] === 0) scramble = scramble.subarray(0, scramble.length - 1);
  return { proto, serverVersion, threadId, capabilities, charset, status, authPlugin, scramble };
}

function mysqlLogin(host, port, timeoutMs, user, password) {
  return new Promise((resolve) => {
    const started = Date.now();
    let done = false;
    let buf = Buffer.alloc(0);
    let stage = "greeting";
    let hs = null;
    const sock = net.connect({ host, port });
    const out = { host, port, username: user };
    const finish = (error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch { /* noop */ }
      if (error) out.error = error;
      out.elapsed_ms = Date.now() - started;
      resolve(out);
    };
    const timer = setTimeout(() => finish(out.error || `timeout in stage ${stage}`), timeoutMs);
    sock.on("error", (e) => finish(e.code || e.message));
    sock.once("connect", () => { out.tcp_connected = true; });
    const readPacket = () => {
      if (buf.length < 4) return null;
      const len = buf[0] | (buf[1] << 8) | (buf[2] << 16);
      if (buf.length < 4 + len) return null;
      const seq = buf[3];
      const payload = buf.subarray(4, 4 + len);
      buf = buf.subarray(4 + len);
      return { seq, payload };
    };
    const sendPacket = (seq, payload) => {
      const header = Buffer.alloc(4);
      header.writeUIntLE(payload.length, 0, 3);
      header[3] = seq & 0xff;
      sock.write(Buffer.concat([header, payload]));
    };
    const sendAuth = () => {
      const plugin = hs.authPlugin || "mysql_native_password";
      const token = plugin === "caching_sha2_password" ? cachingSha2Token(password, hs.scramble) : mysqlNativeToken(password, hs.scramble);
      const caps = 0x00000001 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00080000 | 0x00000004;
      const parts = [];
      const capBuf = Buffer.alloc(4); capBuf.writeUInt32LE(caps, 0); parts.push(capBuf);
      const maxBuf = Buffer.alloc(4); maxBuf.writeUInt32LE(16 * 1024 * 1024, 0); parts.push(maxBuf);
      parts.push(Buffer.from([45])); // utf8mb4_general_ci
      parts.push(Buffer.alloc(23));
      parts.push(Buffer.from(user, "utf8"), Buffer.from([0]));
      parts.push(Buffer.from([token.length]), token);
      parts.push(Buffer.from(plugin, "latin1"), Buffer.from([0]));
      sendPacket(1, Buffer.concat(parts));
      out.auth_plugin_used = plugin;
      stage = "auth-result";
    };
    const parseErr = (p) => {
      const code = p.readUInt16LE(1);
      let msg = p.subarray(3).toString("utf8");
      if (msg.startsWith("#")) msg = msg.slice(6);
      return { code, message: msg };
    };
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      let pkt;
      while ((pkt = readPacket())) {
        if (stage === "greeting") {
          if (pkt.payload[0] === 0xff) { out.error = "server rejected connection before handshake"; return finish(out.error); }
          hs = parseHandshake(pkt.payload);
          out.protocol_version = hs.proto;
          out.server_version = hs.serverVersion;
          out.thread_id = hs.threadId;
          out.auth_plugin = hs.authPlugin;
          out.capabilities = {
            ssl: !!(hs.capabilities & 0x800),
            secure_connection: !!(hs.capabilities & 0x8000),
            plugin_auth: !!(hs.capabilities & 0x80000),
            connect_with_db: !!(hs.capabilities & 0x8),
            deprecated_eof: !!(hs.capabilities & 0x1000000),
            session_track: !!(hs.capabilities & 0x800000),
          };
          out.scramble_bytes = hs.scramble.length;
          if (user == null) { stage = "done"; return finish(); }
          sendAuth();
          continue;
        }
        if (stage === "auth-result") {
          const p = pkt.payload;
          if (p[0] === 0x00) {
            out.authenticated = true;
            const ok = { affected_rows: p[1], last_insert_id: p.readUIntLE(2, 2) };
            out.auth_result = "OK";
            out.ok_packet = ok;
            stage = "done";
            return finish();
          }
          if (p[0] === 0xff) {
            out.authenticated = false;
            out.auth_result = "ERR";
            out.error_packet = parseErr(p);
            stage = "done";
            return finish();
          }
          if (p[0] === 0x01) {
            // AuthMoreData (caching_sha2_password)
            if (p[1] === 0x03) { out.auth_stage = "fast_auth_success_wait_ok"; continue; }
            if (p[1] === 0x04) {
              out.authenticated = false;
              out.auth_result = "FULL_AUTH_REQUIRED";
              out.note = "caching_sha2_password requires full authentication over TLS/RSA — cannot verify password without server public key exchange";
              stage = "done";
              return finish();
            }
            if (p[1] === 0x02) continue; // auth switch request: server asks for a different plugin
          }
          if (p[0] === 0xfe) {
            // AuthSwitchRequest: 0xfe + plugin name NUL + data
            const rest = p.subarray(1);
            const z = rest.indexOf(0);
            if (z > 0) {
              const newPlugin = rest.subarray(0, z).toString("latin1");
              let newScramble = rest.subarray(z + 1);
              while (newScramble.length && newScramble[newScramble.length - 1] === 0) newScramble = newScramble.subarray(0, newScramble.length - 1);
              out.auth_switched_to = newPlugin;
              const token = newPlugin === "caching_sha2_password" ? cachingSha2Token(password, newScramble) : mysqlNativeToken(password, newScramble);
              sendPacket(pkt.seq + 1, token);
              continue;
            }
          }
        }
        if (stage === "fast_auth_success_wait_ok" || stage === "auth-result") {
          if (pkt.payload[0] === 0x00) { out.authenticated = true; out.auth_result = "OK"; stage = "done"; return finish(); }
          if (pkt.payload[0] === 0xff) { out.authenticated = false; out.auth_result = "ERR"; out.error_packet = parseErr(pkt.payload); stage = "done"; return finish(); }
        }
      }
    });
    sock.on("close", () => finish(out.error || (stage === "auth-result" ? "connection closed before auth result" : undefined)));
  });
}

function mysqlVersionHints(version) {
  const hints = [];
  const bare = String(version || "");
  const maria = /mariadb/i.test(bare);
  const m = bare.match(/(\d+)\.(\d+)\.(\d+)/);
  if (!m) return hints;
  const [maj, min, pat] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (maria) {
    if (maj < 10 || (maj === 10 && min < 6)) hints.push("MariaDB before 10.6 is end-of-life with unfixed security issues");
    return hints;
  }
  if (maj < 5 || (maj === 5 && min < 7)) hints.push("MySQL 5.6/5.5 are end-of-life; many unfixed privilege-escalation and DoS CVEs");
  else if (maj === 5 && min === 7) hints.push("MySQL 5.7 is end-of-life (Oct 2023) — upgrade to 8.0+");
  else if (maj === 8 && min === 0 && (pat < 35 || (pat === 35))) hints.push("MySQL 8.0 before 8.0.35 has multiple fixed vulnerabilities; use 8.0.36+ or 8.4 LTS");
  if (/^5\.0/.test(bare)) hints.push("MySQL 5.0 has trivial authentication bypasses and no password hashing");
  return hints;
}

defineTool({
  id: "mysql_audit",
  label: "MySQL/MariaDB login handshake audit",
  group: "services",
  brief: "Negotiate MySQL protocol handshake, capture version/auth plugin/capabilities/SSL support, test a username+password login.",
  description:
    "Speak the real MySQL client/server protocol over TCP. Reads the server greeting packet (protocol version 10, server version, thread id, connection capabilities, charset, auth plugin name and scramble), then tests a login using mysql_native_password or caching_sha2_password fast-auth with a supplied username (default root) and password (default empty) and reports OK/ERR (code+message, e.g. 1045 access denied) or full-auth-required. Reports server version, EOL/CVE hints, whether TLS is offered, plugin auth/session-track capabilities, and round-trip timing.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "MySQL host" },
      port: { type: "integer", description: "MySQL port (default 3306)" },
      username: { type: "string", description: "Username to test (default root)" },
      password: { type: "string", description: "Password to test (default empty string — tests root with no password)" },
      timeout_ms: { type: "integer", description: "Total timeout ms (default 8000, max 15000)" },
    },
    required: ["host"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 3306, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 8000, 2000, 15000);
    const username = args.username != null ? String(args.username) : "root";
    const password = args.password != null ? String(args.password) : "";
    const r = await mysqlLogin(host, port, timeoutMs, username, password);
    if (!r.tcp_connected) throw new Error(`could not connect to ${host}:${port}: ${r.error || "connection failed"}`);
    if (!r.server_version) throw new Error(`not a MySQL server or handshake failed: ${r.error || "no greeting packet"}`);
    const findings = [];
    if (r.authenticated === true) {
      findings.push({ severity: password === "" ? "critical" : "high", issue: `MySQL login succeeded as "${username}" with ${password === "" ? "an EMPTY password" : "the supplied password"} on ${host}:${port} (server ${r.server_version})` });
    } else if (r.error_packet) {
      findings.push({ severity: r.error_packet.code === 1045 ? "info" : "low", issue: `Login for "${username}" failed with MySQL error ${r.error_packet.code}: ${truncate(r.error_packet.message, 160)}` });
    }
    if (!r.capabilities?.ssl) findings.push({ severity: "medium", issue: "Server does not advertise CLIENT_SSL — credentials and queries travel in plaintext" });
    if (r.protocol_version !== 10) findings.push({ severity: "low", issue: `Unusual handshake protocol version ${r.protocol_version} (expected 10)` });
    const hints = mysqlVersionHints(r.server_version);
    for (const h of hints) findings.push({ severity: "medium", issue: h });
    if (/mariadb/i.test(r.server_version || "")) findings.push({ severity: "info", issue: "Server identifies as MariaDB" });
    if (r.auth_plugin === "mysql_native_password") findings.push({ severity: "low", issue: "Default auth plugin is mysql_native_password (SHA1-based, fast offline cracking)" });
    if (r.auth_plugin === "caching_sha2_password") findings.push({ severity: "info", issue: "Server uses caching_sha2_password (MySQL 8 default)" });
    return {
      host,
      port,
      protocol_version: r.protocol_version,
      server_version: r.server_version,
      thread_id: r.thread_id,
      auth_plugin_default: r.auth_plugin,
      capabilities: r.capabilities,
      login_test: {
        username,
        password_provided: password !== "",
        plugin_used: r.auth_plugin_used,
        auth_switched_to: r.auth_switched_to,
        result: r.auth_result || "no_result",
        authenticated: r.authenticated === true,
        error_packet: r.error_packet,
        note: r.note,
        elapsed_ms: r.elapsed_ms,
      },
      error: r.error,
      findings,
      note: "Only a single login attempt was made; no queries or writes were issued.",
    };
  },
});
