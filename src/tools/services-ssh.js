import net from "node:net";
import { defineTool } from "../registry.js";
import { cleanHost, toInt, truncate } from "../lib/util.js";

function readNameList(payload, off) {
  if (off + 4 > payload.length) return { list: [], next: off };
  const len = payload.readUInt32BE(off);
  off += 4;
  if (off + len > payload.length) return { list: [], next: payload.length };
  const text = payload.subarray(off, off + len).toString("latin1");
  return { list: text ? text.split(",").filter(Boolean) : [], next: off + len };
}

function parseKexInit(payload) {
  if (payload.length < 17 || payload[0] !== 20) return null;
  let off = 17; // type + 16-byte cookie
  const fields = {};
  for (const name of ["kex_algorithms", "server_host_key_algorithms", "encryption_c2s", "encryption_s2c", "mac_c2s", "mac_s2c", "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c"]) {
    const r = readNameList(payload, off);
    fields[name] = r.list;
    off = r.next;
  }
  if (off < payload.length) fields.first_kex_packet_follows = payload[off] === 1;
  return fields;
}

function sshProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = net.connect({ host, port });
    let buf = Buffer.alloc(0);
    let bannerText = "";
    let preBanner = "";
    let sentBanner = false;
    let done = false;
    let error = null;
    const finish = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (err && !error) error = err;
      try { sock.destroy(); } catch { /* noop */ }
      resolve({ host, port, banner: bannerText || undefined, pre_banner: preBanner || undefined, kexinit: result.kex, server_kexinit_raw_bytes: rawLen, error: error || undefined, elapsed_ms: Date.now() - started });
    };
    const result = {};
    let rawLen = 0;
    const timer = setTimeout(() => finish(error || (sentBanner ? (result.kex ? undefined : "timeout waiting for KEXINIT") : "timeout waiting for SSH banner")), timeoutMs);
    sock.on("error", (e) => finish(e.code || e.message));
    sock.on("close", () => finish(error));
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!sentBanner) {
        const idx = buf.indexOf(10); // \n
        if (idx < 0) {
          if (buf.length > 8192) return finish("banner too long");
          return;
        }
        const line = buf.subarray(0, idx + 1).toString("latin1").replace(/\r?\n$/, "");
        const next = buf.subarray(idx + 1);
        if (line.startsWith("SSH-")) {
          bannerText = line;
          buf = next;
          sentBanner = true;
          try { sock.write(Buffer.from("SSH-2.0-nyx_audit_1.0\r\n", "latin1")); } catch { /* noop */ }
          if (bannerText.startsWith("SSH-1.")) {
            result.legacy = true;
            return finish();
          }
        } else {
          preBanner += line + "\n";
          buf = next;
          if (preBanner.length > 4096) return finish("non-SSH server (no SSH banner)");
          return;
        }
      }
      // binary phase: parse SSH packets until KEXINIT found
      while (buf.length >= 4) {
        const pktLen = buf.readUInt32BE(0);
        if (pktLen < 2 || pktLen > 35000) return finish(`invalid SSH packet length ${pktLen}`);
        if (buf.length < 4 + pktLen) break;
        const padLen = buf[4];
        const payload = buf.subarray(5, 4 + pktLen - padLen);
        buf = buf.subarray(4 + pktLen);
        rawLen = pktLen;
        const msgType = payload[0];
        if (msgType === 20 && !result.kex) {
          result.kex = parseKexInit(payload);
          if (result.kex) return finish();
        } else if (msgType === 3) {
          // SSH_MSG_UNIMPLEMENTED or KEXINIT skipped by some servers
          continue;
        } else if (msgType === 4 || msgType === 21 || msgType === 1) {
          // disconnect/rekey/newkeys — stop
          return finish();
        }
      }
    });
  });
}

const WEAK = {
  kex: ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1", "gss-group1-sha1-", "gss-gex-sha1-", "rsa1024-sha1"],
  hostkey: ["ssh-dss", "ssh-rsa"],
  cipher: ["arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se", "none"],
  mac: ["hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com", "hmac-sha1", "none"],
  compression: ["zlib", "zlib@openssh.com"],
};

function matchWeak(list, patterns) {
  const hits = [];
  for (const item of list || []) {
    for (const p of patterns) {
      if (p.endsWith("-") ? item.startsWith(p) : item === p) { hits.push(item); break; }
    }
  }
  return hits;
}

function parseBanner(banner) {
  const m = String(banner || "").match(/^SSH-(2\.0|1\.[0-9]+)-([^\s]+)(?:\s+(.*))?$/);
  if (!m) return {};
  const software = m[2];
  const comments = m[3] || "";
  const om = software.match(/^OpenSSH_([0-9.]+)p?(\d+)?/i);
  return {
    protocol: m[1],
    software,
    comments,
    openssh: !!om,
    openssh_version: om ? om[0].replace(/^OpenSSH_/i, "") : undefined,
    ubuntu: /Ubuntu/i.test(comments) ? comments.match(/Ubuntu[^\s]*/)?.[0] : undefined,
    debian: /Debian/i.test(comments) ? comments.match(/Debian[^\s]*/)?.[0] : undefined,
    dropbear: /dropbear/i.test(software) ? software : undefined,
  };
}

function sshVersionHints(info) {
  const hints = [];
  const v = String(info.openssh_version || "");
  const m = v.match(/^(\d+)\.(\d+)/);
  if (!m) return hints;
  const [maj, min] = [Number(m[1]), Number(m[2])];
  const lt = (a, b, c, d) => (a < b) || (a === b && c < d);
  // regreSSHion CVE-2024-6387: 8.5p1..9.7p1 on glibc (exclude 9.8+), and <4.4p1
  if ((maj === 8 && min >= 5) || maj === 9) {
    if (maj === 9 && min >= 8) { /* fixed */ }
    else if (!/openbsd/i.test(info.comments || "")) hints.push("CVE-2024-6387 (regreSSHion): unauthenticated remote code execution race condition in sshd signal handler (glibc); fixed in 9.8p1");
  }
  if (maj === 9 && min < 8) hints.push("CVE-2023-48795 (Terrapin): prefix truncation attack against ChaCha20-Poly1305 and EtM when strict KEX extension is absent; fixed in 9.6p1");
  if (maj < 9 || (maj === 9 && min < 3)) hints.push("CVE-2023-38408: ssh-agent PKCS#11 remote code execution; fixed in 9.3p2");
  if (maj < 9 || (maj === 9 && min < 6)) hints.push("CVE-2023-51384 / CVE-2023-51385: ssh-agent destination constraints and ProxyCommand injection; fixed in 9.6p1");
  if (lt(maj, 8, 5, 0)) hints.push("Older than 8.5 — many security fixes missing");
  if (maj < 7 || (maj === 7 && min < 4)) hints.push("OpenSSH <7.4 has known issues (e.g. CVE-2016-0777 roaming client, CVE-2018-15473 user enumeration in <=7.7)");
  if (maj === 7 && min <= 7) hints.push("CVE-2018-15473: username enumeration via malformed packets (<=7.7)");
  if (maj < 6) hints.push("Legacy OpenSSH <6.0 — multiple RCE/user-enumeration issues");
  return hints;
}

defineTool({
  id: "ssh_audit",
  label: "SSH banner & algorithm audit",
  group: "services",
  brief: "Grab SSH banner, parse the server KEXINIT algorithms, flag weak crypto (CBC, SHA-1, ssh-dss/ssh-rsa, zlib), Terrapin and version CVEs.",
  description:
    "Audit an SSH server without authenticating. Reads the banner (including pre-banner lines), replies with a client banner, receives the server's binary SSH_MSG_KEXINIT packet and parses all 10 name-lists: KEX algorithms, host key algorithms, client/server ciphers, MACs, compression and languages. Flags weak algorithms (group1-sha1, ssh-dss, ssh-rsa/SHA-1, CBC ciphers, arcfour/3des, hmac-md5, 64-bit MACs, zlib compression), detects Terrapin exposure (EtM/ChaCha20-Poly1305 without kex-strict), and maps the OpenSSH/Dropbear version to known CVEs including regreSSHion (CVE-2024-6387), CVE-2023-38408 and CVE-2018-15473.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "SSH host" },
      port: { type: "integer", description: "SSH port (default 22)" },
      timeout_ms: { type: "integer", description: "Total handshake timeout ms (default 6000, max 15000)" },
    },
    required: ["host"],
  },
  timeoutMs: 25000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 22, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 6000, 1500, 15000);
    const r = await sshProbe(host, port, timeoutMs);
    if (!r.banner && r.error) throw new Error(`SSH probe failed: ${r.error}`);
    if (!r.banner) throw new Error("target did not send an SSH banner (not an SSH service or filtered)");
    const info = parseBanner(r.banner);
    const findings = [];
    const kex = r.kexinit;
    const weak = { kex: [], hostkey: [], cipher: [], mac: [], compression: [] };
    if (kex) {
      weak.kex = matchWeak(kex.kex_algorithms, WEAK.kex);
      weak.hostkey = matchWeak(kex.server_host_key_algorithms, WEAK.hostkey);
      const ciphers = Array.from(new Set([...(kex.encryption_c2s || []), ...(kex.encryption_s2c || [])]));
      const macs = Array.from(new Set([...(kex.mac_c2s || []), ...(kex.mac_s2c || [])]));
      const comp = Array.from(new Set([...(kex.compression_c2s || []), ...(kex.compression_s2c || [])]));
      weak.cipher = matchWeak(ciphers, WEAK.cipher);
      weak.mac = matchWeak(macs, WEAK.mac);
      weak.compression = matchWeak(comp, WEAK.compression);
      if (weak.kex.length) findings.push({ severity: weak.kex.some((k) => /group1|sha1/.test(k)) ? "high" : "medium", issue: `Weak KEX algorithms offered: ${weak.kex.join(", ")}` });
      if (weak.hostkey.includes("ssh-dss")) findings.push({ severity: "high", issue: "DSA host key algorithm ssh-dss offered (1024-bit DSA, deprecated)" });
      if (weak.hostkey.includes("ssh-rsa")) findings.push({ severity: "medium", issue: "ssh-rsa (SHA-1 signature) host key algorithm offered" });
      if (weak.cipher.length) findings.push({ severity: "high", issue: `Weak ciphers offered: ${weak.cipher.join(", ")}` });
      if (weak.mac.length) findings.push({ severity: "medium", issue: `Weak MACs offered: ${weak.mac.join(", ")}` });
      if (weak.compression.length) findings.push({ severity: "low", issue: `Compression offered (${weak.compression.join(", ")}) — CRIME-style compression oracle risk` });
      const strict = (kex.kex_algorithms || []).includes("kex-strict-s-v00@openssh.com");
      const etmOrChaCha = ciphers.some((c) => /chacha20-poly1305|-etm@openssh\.com/.test(c));
      if (etmOrChaCha && !strict) findings.push({ severity: "medium", issue: "Terrapin (CVE-2023-48795): ChaCha20-Poly1305/EtM offered without kex-strict-s-v00@openssh.com" });
      if (strict) findings.push({ severity: "info", issue: "kex-strict-s-v00@openssh.com supported (Terrapin mitigated)" });
    } else {
      findings.push({ severity: "info", issue: r.error || "KEXINIT not received (server may require version-specific handshake or closed early)" });
    }
    const hints = sshVersionHints(info);
    for (const h of hints) findings.push({ severity: /CVE-2024-6387|regreSSHion/.test(h) ? "critical" : "medium", issue: h });
    if (info.software) findings.push({ severity: "info", issue: `Banner: ${r.banner}` });
    if (/dropbear/i.test(info.software || "") && /dropbear_201[0-9]|dropbear_0\./.test(info.software || "")) findings.push({ severity: "high", issue: `Old Dropbear version ${info.software}` });
    return {
      host,
      port,
      banner: r.banner,
      pre_banner: r.pre_banner,
      software: info.software,
      comments: info.comments,
      protocol: info.protocol,
      os_hint: info.ubuntu || info.debian || (/openbsd/i.test(info.comments || "") ? "OpenBSD" : /freebsd/i.test(info.comments || "") ? "FreeBSD" : info.ubuntu || /debian/i.test(info.software || "") ? "Debian" : undefined),
      kex_algorithms: kex?.kex_algorithms?.slice(0, 60),
      host_key_algorithms: kex?.server_host_key_algorithms,
      ciphers: kex ? Array.from(new Set([...(kex.encryption_c2s || []), ...(kex.encryption_s2c || [])])) : undefined,
      macs: kex ? Array.from(new Set([...(kex.mac_c2s || []), ...(kex.mac_s2c || [])])) : undefined,
      compression: kex ? Array.from(new Set([...(kex.compression_c2s || []), ...(kex.compression_s2c || [])])) : undefined,
      weak_algorithms: kex ? weak : undefined,
      strict_kex: kex ? (kex.kex_algorithms || []).includes("kex-strict-s-v00@openssh.com") : undefined,
      cve_hints: hints,
      findings,
      note: "Banner + KEXINIT inspection only; no authentication attempts were made.",
    };
  },
});
