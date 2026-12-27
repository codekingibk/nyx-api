import net from "node:net";
import tls from "node:tls";
import dns from "node:dns/promises";
import { errMessage, isIp } from "./util.js";

export const PORT_PRESETS = {
  top: [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
    179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432,
    5555, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
    9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
  ],
  top20: [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080],
  web: [80, 443, 3000, 3001, 4443, 5000, 5173, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090],
  db: [1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 9300, 11211, 27017, 27018],
  windows: [135, 139, 445, 3389, 5985, 5986],
  mail: [25, 110, 143, 465, 587, 993, 995],
  remote: [22, 23, 3389, 5900, 5985, 5986],
};

export function parsePortSpec(spec, opts = {}) {
  const { maxPorts = 1024, defaultPreset = "top" } = opts;
  if (Array.isArray(spec)) {
    const ports = Array.from(new Set(spec.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)));
    return { label: "list", ports: ports.slice(0, maxPorts), total: ports.length };
  }
  const raw = String(spec ?? "").trim();
  if (!raw) return { label: defaultPreset, ports: [...PORT_PRESETS[defaultPreset]].slice(0, maxPorts) };
  const lower = raw.toLowerCase();
  if (PORT_PRESETS[lower]) return { label: lower, ports: [...PORT_PRESETS[lower]].slice(0, maxPorts) };
  const ports = new Set();
  let total = 0;
  for (const part of lower.split(/[\s,;]+/).filter(Boolean)) {
    const range = part.match(/^(\d+)-(\d+)$/);
    if (range) {
      const a = Number(range[1]);
      const b = Number(range[2]);
      if (a < 1 || b > 65535 || a > b) throw new Error(`invalid port range: ${part}`);
      total += b - a + 1;
      for (let p = a; p <= b && ports.size < maxPorts; p++) ports.add(p);
    } else if (/^\d+$/.test(part)) {
      const p = Number(part);
      if (p < 1 || p > 65535) throw new Error(`invalid port: ${part}`);
      total++;
      if (ports.size < maxPorts) ports.add(p);
    } else {
      throw new Error(`invalid port specification: ${part}`);
    }
  }
  if (!ports.size) throw new Error("no valid ports in specification");
  return { label: "custom", ports: Array.from(ports), total };
}

export async function resolveHost(host) {
  const h = String(host || "").trim();
  if (!h) throw new Error("host is required");
  if (isIp(h)) return h;
  try {
    const res = await dns.lookup(h, { family: 0 });
    return res.address;
  } catch (e) {
    throw new Error(`could not resolve host '${h}': ${errMessage(e)}`);
  }
}

export function tcpConnect(host, port, timeoutMs = 1500) {
  const started = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    const socket = new net.Socket();
    const finish = (open, error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve({ open, ms: Date.now() - started, error });
    };
    const timer = setTimeout(() => finish(false, "timeout"), timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("error", (e) => finish(false, e.code || e.message || "error"));
    socket.connect(port, host);
  });
}

/**
 * Raw TCP or TLS exchange: connect, optionally send, collect bytes until timeout/close/maxBytes.
 */
export function tcpExchange(host, port, opts = {}) {
  const {
    tls: useTls = false,
    servername,
    send,
    sendDelayMs = 0,
    readMs = 1800,
    connectMs = 6000,
    maxBytes = 65536,
    insecure = true,
    waitForClose = false,
  } = opts;
  const started = Date.now();
  return new Promise((resolve) => {
    let socket;
    let settled = false;
    let data = "";
    let raw = Buffer.alloc(0);
    let bytes = 0;
    let connectTimer = null;
    let readTimer = null;

    const finish = (partial = {}) => {
      if (settled) return;
      settled = true;
      if (connectTimer) clearTimeout(connectTimer);
      if (readTimer) clearTimeout(readTimer);
      try {
        socket?.destroy();
      } catch {
        /* noop */
      }
      if (!partial.raw) partial.raw = raw;
      resolve({
        connected: !!partial.connected,
        data,
        raw: partial.raw || raw,
        bytes,
        elapsedMs: Date.now() - started,
        error: partial.error,
        closedByPeer: partial.closedByPeer,
        protocol: socket?.getProtocol?.() || undefined,
        cipher: socket?.getCipher?.()?.name || undefined,
      });
    };

    const armRead = () => {
      if (readTimer) clearTimeout(readTimer);
      readTimer = setTimeout(() => finish({ connected: true }), readMs);
    };

    try {
      if (useTls) {
        socket = tls.connect({
          host,
          port,
          servername: servername || (isIp(host) ? undefined : host),
          rejectUnauthorized: !insecure,
          timeout: connectMs,
        });
      } else {
        socket = net.connect({ host, port });
      }
    } catch (e) {
      resolve({ connected: false, data: "", raw, bytes: 0, elapsedMs: 0, error: errMessage(e) });
      return;
    }

    connectTimer = setTimeout(() => {
      finish({ connected: false, raw, error: `connect timeout after ${connectMs}ms` });
    }, connectMs);

    const onReady = () => {
      if (connectTimer) clearTimeout(connectTimer);
      const doSend = () => {
        try {
          if (send != null && send !== "") {
            socket.write(Buffer.isBuffer(send) ? send : Buffer.from(String(send)));
          }
        } catch (e) {
          finish({ connected: true, raw, error: `write failed: ${errMessage(e)}` });
          return;
        }
        armRead();
      };
      if (sendDelayMs > 0) setTimeout(doSend, sendDelayMs);
      else doSend();
    };

    if (useTls) socket.once("secureConnect", onReady);
    else socket.once("connect", onReady);

    socket.on("data", (chunk) => {
      const buf = Buffer.from(chunk);
      const room = maxBytes - raw.length;
      if (room <= 0) return;
      const piece = buf.subarray(0, room);
      raw = Buffer.concat([raw, piece]);
      bytes = raw.length;
      data += piece.toString("utf8");
      if (bytes >= maxBytes) finish({ connected: true, raw });
      else if (!waitForClose) {
        // keep extending the idle window slightly while data arrives
        armRead();
      }
    });

    socket.on("error", (e) => {
      finish({ connected: bytes > 0 || socket?.connecting === false, raw, error: e.code || e.message || "socket error" });
    });

    socket.on("timeout", () => {
      finish({ connected: socket?.connecting === false, raw, error: `connect timeout after ${connectMs}ms` });
    });

    const onClose = () => finish({ connected: true, closedByPeer: true, raw });
    if (useTls) socket.once("close", onClose);
    else socket.once("close", onClose);
  });
}

export function tlsPeerInfo(host, port = 443, opts = {}) {
  const { servername, timeoutMs = 8000 } = opts;
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = tls.connect({
      host,
      port,
      servername: servername || (isIp(host) ? undefined : host),
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        /* noop */
      }
      fn(value);
    };
    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate(true);
        if (!cert || !cert.subject) {
          finish(reject, new Error("no certificate presented"));
          return;
        }
        const chain = [];
        let c = cert;
        const seen = new Set();
        while (c && !seen.has(c.fingerprint256)) {
          seen.add(c.fingerprint256);
          chain.push({
            subject: c.subject,
            issuer: c.issuer,
            valid_from: c.valid_from,
            valid_to: c.valid_to,
            fingerprint256: c.fingerprint256,
          });
          c = c.issuerCertificate && c.issuerCertificate.fingerprint256 !== c.fingerprint256 ? c.issuerCertificate : null;
        }
        const san = String(cert.subjectaltname || "")
          .split(",")
          .map((s) => s.trim().replace(/^DNS:/, ""))
          .filter(Boolean);
        let daysRemaining = null;
        const exp = Date.parse(cert.valid_to);
        if (Number.isFinite(exp)) daysRemaining = Math.floor((exp - Date.now()) / 86400000);
        finish(resolve, {
          host,
          port,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name,
          alpn: socket.alpnProtocol || null,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : undefined,
          subject: cert.subject,
          issuer: cert.issuer,
          subjectaltname: san,
          serialNumber: cert.serialNumber,
          valid_from: cert.valid_from,
          valid_to: cert.valid_to,
          days_remaining: daysRemaining,
          fingerprint256: cert.fingerprint256,
          chain_length: chain.length,
          chain,
        });
      } catch (e) {
        finish(reject, e);
      }
    });
    socket.once("timeout", () => finish(reject, new Error(`TLS handshake timed out after ${timeoutMs}ms`)));
    socket.once("error", (e) => finish(reject, new Error(`TLS error: ${errMessage(e)}`)));
  });
}

export const SERVICE_BY_PORT = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
  135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
  514: "syslog", 587: "submission", 631: "ipp", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks",
  1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "http-alt",
  3306: "mysql", 3389: "rdp", 4444: "http-alt", 5000: "http-alt", 5432: "postgresql", 5601: "kibana",
  5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes", 7001: "weblogic",
  8000: "http-alt", 8008: "http-alt", 8080: "http-alt", 8081: "http-alt", 8088: "http-alt", 8443: "https-alt",
  8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch",
  10000: "webmin", 10250: "kubelet", 11211: "memcached", 15672: "rabbitmq", 27017: "mongodb", 27018: "mongodb",
  50000: "http-alt",
};

export function guessService(port, banner = "") {
  const b = String(banner || "");
  if (/SSH-\d/i.test(b)) return "ssh";
  if (/^220[\s\S]*FTP/i.test(b) || /vsftpd|proftpd|pure-ftpd/i.test(b)) return "ftp";
  if (/^220[\s\S]*SMTP/i.test(b) || /Postfix|Exim|Sendmail/i.test(b)) return "smtp";
  if (/^\+OK/i.test(b)) return "pop3";
  if (/^\* OK/i.test(b)) return "imap";
  if (/^RFB \d/i.test(b)) return "vnc";
  if (/^-ERR|redis_version|Redis/i.test(b)) return "redis";
  if (/HTTP\/\d/i.test(b)) return "http";
  if (/mysql_native_password|caching_sha2_password/i.test(b)) return "mysql";
  if (/^STAT |memcached/i.test(b)) return "memcached";
  if (/^220[\s\S]*Serv-U|^220[\s\S]*Microsoft FTP/i.test(b)) return "ftp";
  if (/^220[\s\S]*ESMTP/i.test(b)) return "smtp";
  if (/AMQP/i.test(b)) return "amqp";
  return SERVICE_BY_PORT[port] || "unknown";
}
