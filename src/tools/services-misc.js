import net from "node:net";
import { defineTool } from "../registry.js";
import { scriptedExchange } from "../lib/session.js";
import { cleanHost, errMessage, toInt, truncate, unique } from "../lib/util.js";

function safeText(s) {
  return String(s || "").replace(/[^\x09\x0a\x0d\x20-\x7e]/g, ".");
}

/* ------------------------------ ftp_anonymous ----------------------------- */

function openLineClient(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    let buf = "";
    let waiter = null;
    const timer = setTimeout(() => { sock.destroy(); reject(new Error(`connect timeout after ${timeoutMs}ms`)); }, timeoutMs);
    const flush = () => {
      if (!waiter) return;
      if (waiter.re.test(buf)) {
        const w = waiter;
        waiter = null;
        clearTimeout(w.timer);
        const out = buf;
        buf = "";
        w.resolve(out);
      }
    };
    sock.on("data", (chunk) => {
      buf += chunk.toString("latin1");
      if (buf.length > 200000) buf = buf.slice(-200000);
      flush();
    });
    sock.once("error", (e) => { clearTimeout(timer); reject(new Error(e.code || e.message)); });
    sock.once("connect", () => {
      clearTimeout(timer);
      resolve({
        waitFor(re, ms = 4000) {
          return new Promise((res) => {
            if (re.test(buf)) {
              const out = buf;
              buf = "";
              res(out);
              return;
            }
            const w = { re, resolve: res, timer: setTimeout(() => { if (waiter === w) waiter = null; const out = buf; buf = ""; res(out); }, ms) };
            waiter = w;
          });
        },
        send(line) { try { sock.write(line + "\r\n"); return true; } catch { return false; } },
        close() { try { sock.destroy(); } catch { /* noop */ } },
      });
    });
  });
}

async function ftpAnonymousSession(host, port, timeoutMs, wantList) {
  const c = await openLineClient(host, port, timeoutMs);
  const transcript = [];
  const log = (label, text) => transcript.push({ step: label, response: safeText(text).trim().slice(0, 1500) });
  let dataSockPromise = null;
  let dataText = "";
  try {
    log("banner", await c.waitFor(/^\d{3}[\s-]/, 6000));
    c.send("USER anonymous");
    const userRes = await c.waitFor(/^\d{3}[\s-]/, 4000);
    log("USER anonymous", userRes);
    let loggedIn = /^230/m.test(userRes);
    if (/^331/m.test(userRes)) {
      c.send("PASS anonymous@nyx.local");
      const passRes = await c.waitFor(/^\d{3}[\s-]/, 4000);
      log("PASS anonymous@nyx.local", passRes);
      loggedIn = /^230/m.test(passRes);
    }
    if (!loggedIn) {
      return { connected: true, anonymous_allowed: false, transcript, banner: transcript[0]?.response };
    }
    c.send("SYST");
    log("SYST", await c.waitFor(/^\d{3}[\s-]/, 3000));
    c.send("PWD");
    log("PWD", await c.waitFor(/^\d{3}[\s-]/, 3000));
    c.send("FEAT");
    log("FEAT", await c.waitFor(/^\d{3}[\s-]/, 3000));
    if (wantList) {
      c.send("TYPE A");
      await c.waitFor(/^\d{3}[\s-]/, 3000);
      c.send("PASV");
      const pasv = await c.waitFor(/^\d{3}[\s-]/, 4000);
      log("PASV", pasv);
      const m = pasv.match(/\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)/);
      if (m) {
        const dataHost = `${m[1]}.${m[2]}.${m[3]}.${m[4]}`;
        const dataPort = Number(m[5]) * 256 + Number(m[6]);
        if (dataHost === host || dataHost === "0.0.0.0" || true) {
          dataSockPromise = new Promise((resolve) => {
            const ds = net.connect({ host: dataHost === "0.0.0.0" ? host : dataHost, port: dataPort });
            let text = "";
            const to = setTimeout(() => { try { ds.destroy(); } catch { /* noop */ } resolve(text); }, 5000);
            ds.on("data", (ch) => { text += ch.toString("latin1"); if (text.length > 100000) ds.destroy(); });
            ds.on("end", () => { clearTimeout(to); resolve(text); });
            ds.on("close", () => { clearTimeout(to); resolve(text); });
            ds.on("error", () => { clearTimeout(to); resolve(text); });
          });
          c.send("LIST");
          const list150 = await c.waitFor(/^\d{3}[\s-]/, 4000);
          log("LIST", list150);
          dataText = await dataSockPromise;
          const list226 = await c.waitFor(/^\d{3}[\s-]/, 4000);
          log("LIST complete", list226);
        }
      }
    }
    return { connected: true, anonymous_allowed: true, transcript, banner: transcript[0]?.response, listing: dataText ? safeText(dataText).split(/\r?\n/).filter(Boolean).slice(0, 60) : undefined };
  } finally {
    c.close();
  }
}

defineTool({
  id: "ftp_anonymous",
  label: "FTP anonymous access audit",
  group: "services",
  brief: "Test FTP for anonymous login, grab SYST/PWD/FEAT and optionally list the root directory via PASV LIST.",
  description:
    "Connect to an FTP server, read the 220 banner, attempt a real anonymous login (USER anonymous / PASS anonymous@nyx.local), and if accepted collect SYST, PWD and FEAT responses. Optionally opens a passive data connection (PASV) and issues LIST to enumerate files in the login directory with their sizes. Reports whether anonymous access is allowed, server software/features, TLS support (AUTH TLS in FEAT) and directory contents.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "FTP host" },
      port: { type: "integer", description: "FTP port (default 21)" },
      list_files: { type: "boolean", description: "Run PASV + LIST to enumerate files (default true)" },
      timeout_ms: { type: "integer", description: "Per-step timeout ms (default 4000, max 12000)" },
    },
    required: ["host"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 21, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 4000, 1000, 12000);
    const session = await ftpAnonymousSession(host, port, timeoutMs, args.list_files !== false);
    const allText = session.transcript.map((t) => t.response).join("\n");
    const syst = allText.match(/^215 (.+)$/m)?.[1];
    const pwd = session.transcript.find((t) => t.step === "PWD")?.response.match(/"([^"]+)"/)?.[1];
    const features = (session.transcript.find((t) => t.step === "FEAT")?.response || "").split(/\r?\n/).map((l) => l.trim()).filter((l) => /^[A-Z]/.test(l) && l !== "211-Features:" && l !== "211 End");
    const findings = [];
    if (session.anonymous_allowed) {
      findings.push({ severity: "high", issue: `FTP server allows anonymous login${syst ? ` (SYST: ${syst})` : ""}${pwd ? `; login directory ${pwd}` : ""}` });
      if (session.listing?.length) findings.push({ severity: "medium", issue: `${session.listing.length} entries listed anonymously: ${session.listing.slice(0, 10).map((l) => l.split(/\s+/).slice(-1)[0]).join(", ")}` });
      if (!/^AUTH TLS|^AUTH SSL/im.test(features.join("\n"))) findings.push({ severity: "medium", issue: "FEAT does not advertise AUTH TLS — credentials and data travel in plaintext" });
    } else {
      findings.push({ severity: "info", issue: "Anonymous FTP login was rejected" });
    }
    return {
      host,
      port,
      connected: session.connected,
      anonymous_allowed: session.anonymous_allowed,
      banner: session.banner,
      syst,
      login_directory: pwd,
      features,
      listing: session.listing,
      transcript: session.transcript,
      findings,
    };
  },
});

/* --------------------------------- vnc_audit ------------------------------ */

function vncProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = net.connect({ host, port });
    let stage = "banner";
    let buf = Buffer.alloc(0);
    let done = false;
    const result = { host, port, stages: [] };
    const finish = (error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch { /* noop */ }
      if (error) result.error = error;
      result.elapsed_ms = Date.now() - started;
      resolve(result);
    };
    const timer = setTimeout(() => finish(result.error || `timeout in stage ${stage}`), timeoutMs * 3);
    sock.on("error", (e) => finish(e.code || e.message));
    sock.on("close", () => finish(result.error));
    const take = (n) => { const out = buf.subarray(0, n); buf = buf.subarray(n); return out; };
    const onData = (chunk) => {
      buf = Buffer.concat([buf, Buffer.from(chunk)]);
      try {
        if (stage === "banner") {
          if (buf.length < 12) return;
          const ver = take(12).toString("latin1").trim();
          result.banner = ver;
          const m = ver.match(/^RFB (\d{3})\.(\d{3})$/);
          if (!m) return finish("not a VNC/RFB service");
          result.protocol_version = `${Number(m[1])}.${Number(m[2])}`;
          // reply with 3.8 if server >= 3.8, else 3.3/3.7
          const major = Number(m[1]);
          const minor = Number(m[2]);
          if (major === 3 && minor >= 8) { sock.write(Buffer.from("RFB 003.008\n", "latin1")); result.security_types = []; stage = "sec-types-38"; }
          else if (major === 3 && minor === 7) { sock.write(Buffer.from("RFB 003.007\n", "latin1")); stage = "sec-types-37"; }
          else { sock.write(Buffer.from("RFB 003.003\n", "latin1")); stage = "sec-type-33"; }
          return;
        }
        if (stage === "sec-types-38") {
          if (buf.length < 1) return;
          const count = take(1)[0];
          if (count === 0) {
            if (buf.length < 4) { buf = Buffer.concat([Buffer.from([0]), buf]); return; }
            const reasonLen = take(4).readUInt32BE(0);
            if (buf.length < reasonLen) { buf = Buffer.concat([Buffer.from([0]), Buffer.from(reasonLen.toString(16).padStart(8, "0"), "hex"), buf]); return; }
            const reason = take(reasonLen).toString("latin1");
            result.error = `server refused connection: ${reason}`;
            return finish(result.error);
          }
          if (buf.length < count) return;
          result.security_types = Array.from(take(count));
          result.security_types_hex = result.security_types.map((t) => `0x${t.toString(16).padStart(2, "0")}`);
          if (result.security_types.includes(1)) {
            stage = "sec-none";
            sock.write(Buffer.from([1]));
          } else {
            return finish();
          }
          return;
        }
        if (stage === "sec-types-37") {
          if (buf.length < 1) return;
          const count = take(1)[0];
          if (count === 0) return finish("server refused connection (no security types)");
          if (buf.length < count) return;
          result.security_types = Array.from(take(count));
          if (result.security_types.includes(1)) { stage = "sec-none"; sock.write(Buffer.from([1])); }
          else return finish();
          return;
        }
        if (stage === "sec-type-33") {
          if (buf.length < 4) return;
          const type = take(4).readUInt32BE(0);
          result.security_types = [type];
          if (type === 1) {
            // No security handshake result in 3.3; go straight to ServerInit after ClientInit
            stage = "server-init";
            sock.write(Buffer.from([1]));
          } else if (type === 0) {
            if (buf.length < 4) { buf = Buffer.concat([Buffer.from([0, 0, 0, 0]), buf]); return; }
            const len = take(4).readUInt32BE(0);
            if (buf.length < len) { buf = Buffer.concat([Buffer.from([0, 0, 0, 0]), Buffer.from(len.toString(16).padStart(8, "0"), "hex"), buf]); return; }
            result.error = `server refused connection: ${take(len).toString("latin1")}`;
            return finish(result.error);
          } else return finish();
          return;
        }
        if (stage === "sec-none") {
          if (buf.length < 4) return;
          const res = take(4).readUInt32BE(0);
          result.security_result = res === 0 ? "ok" : "failed";
          if (res !== 0) { result.error = "None security type rejected"; return finish(result.error); }
          stage = "server-init";
          sock.write(Buffer.from([1])); // shared=1
          return;
        }
        if (stage === "server-init") {
          if (buf.length < 24) return;
          result.framebuffer_width = buf.readUInt16BE(0);
          result.framebuffer_height = buf.readUInt16BE(2);
          result.pixel_format_bpp = buf.readUInt8(4);
          result.pixel_format_depth = buf.readUInt8(5);
          result.big_endian = buf.readUInt8(6) === 1;
          result.true_color = buf.readUInt8(7) === 1;
          result.red_max = buf.readUInt16BE(8);
          result.green_max = buf.readUInt16BE(10);
          result.blue_max = buf.readUInt16BE(12);
          const nameLen = buf.readUInt32BE(20);
          if (buf.length < 24 + nameLen) return;
          const name = buf.subarray(24, 24 + nameLen).toString("latin1");
          result.desktop_name = name;
          result.no_auth = true;
          stage = "done";
          return finish();
        }
      } catch (e) {
        finish(errMessage(e));
      }
    };
    sock.on("data", onData);
  });
}

defineTool({
  id: "vnc_audit",
  label: "VNC security audit",
  group: "services",
  brief: "Perform an RFB handshake, list security types, detect No-Auth VNC, read desktop name and framebuffer size.",
  description:
    "Connect to a VNC/RFB server and walk the real protocol handshake: read the RFB banner, negotiate the highest supported protocol version (3.3/3.7/3.8), read the offered security types, and if the None (no-authentication) type is offered, complete the handshake (SecurityResult + ClientInit) and parse ServerInit for desktop name, framebuffer dimensions, pixel format and colour depth. Reports no-auth exposure, offered security types and desktop details.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "VNC host" },
      port: { type: "integer", description: "VNC port (default 5900)" },
      timeout_ms: { type: "integer", description: "Stage timeout ms (default 5000, max 15000)" },
    },
    required: ["host"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 5900, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 5000, 1500, 15000);
    const r = await vncProbe(host, port, timeoutMs);
    if (!r.banner && r.error) throw new Error(`VNC probe failed: ${r.error}`);
    const typeNames = { 1: "None (no auth)", 2: "VNC Authentication (DES)", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS", 19: "VeNCrypt", 20: "GTK-VNC SASL", 21: "MD5 hash auth", 22: "xvp VNC", 30: "Apple Remote Desktop", 35: "TLSVnc", 36: "TLSPlain", 129: "RSA-AES", 130: "RSA-AES256", 131: "RSA-AES-VeNCrypt" };
    const findings = [];
    if (r.no_auth) findings.push({ severity: "critical", issue: `VNC server offers No Authentication — full remote desktop access for "${r.desktop_name || "unknown"}" (${r.framebuffer_width}x${r.framebuffer_height})` });
    else if (r.security_types?.includes(2)) findings.push({ severity: "medium", issue: "VNC server requires classic VNC Authentication (DES, 8-character password, no lockout by default) — capture challenge/response to crack offline" });
    else if (Array.isArray(r.security_types) && r.security_types.length && !r.security_types.includes(1)) findings.push({ severity: "info", issue: `VNC security types offered: ${r.security_types.map((t) => typeNames[t] || `type ${t}`).join(", ")}` });
    if (r.protocol_version && Number(r.protocol_version.replace(".", "")) < 38 && r.no_auth === undefined) findings.push({ severity: "low", issue: `Legacy RFB ${r.protocol_version}` });
    return {
      host,
      port,
      banner: r.banner,
      protocol_version: r.protocol_version,
      security_types: r.security_types,
      security_type_names: (r.security_types || []).map((t) => typeNames[t] || `type ${t}`),
      security_result: r.security_result,
      no_auth: r.no_auth === true,
      desktop_name: r.desktop_name,
      framebuffer: r.framebuffer_width ? { width: r.framebuffer_width, height: r.framebuffer_height, bpp: r.pixel_format_bpp, depth: r.pixel_format_depth, true_color: r.true_color, big_endian: r.big_endian, red_max: r.red_max, green_max: r.green_max, blue_max: r.blue_max } : undefined,
      error: r.error,
      elapsed_ms: r.elapsed_ms,
      findings,
    };
  },
});
