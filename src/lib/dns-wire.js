import net from "node:net";

export const DNS_TYPES = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
  35: "NAPTR", 43: "DS", 44: "SSHFP", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 52: "TLSA", 64: "SVCB",
  65: "HTTPS", 255: "ANY", 257: "CAA", 252: "AXFR",
};

export const DNS_TYPE_CODES = Object.fromEntries(Object.entries(DNS_TYPES).map(([k, v]) => [v, Number(k)]));

export function encodeName(name) {
  const clean = String(name || "").replace(/\.$/, "");
  const parts = clean.split(".").filter(Boolean);
  const bufs = [];
  for (const p of parts) {
    const b = Buffer.from(p, "utf8");
    if (b.length > 63) throw new Error(`DNS label too long: ${p}`);
    bufs.push(Buffer.from([b.length]), b);
  }
  bufs.push(Buffer.from([0]));
  return Buffer.concat(bufs);
}

export function buildDnsQuery(name, qtype, id = Math.floor(Math.random() * 65535), flags = 0) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id & 0xffff, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  const question = Buffer.concat([encodeName(name), Buffer.from([(qtype >> 8) & 0xff, qtype & 0xff, 0, 1])]);
  return Buffer.concat([header, question]);
}

function readName(buf, offset) {
  const labels = [];
  let pos = offset;
  let jumped = false;
  let endPos = offset;
  let guard = 0;
  while (pos < buf.length && guard++ < 128) {
    const len = buf[pos];
    if (len === 0) {
      pos += 1;
      if (!jumped) endPos = pos;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) break;
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) {
        endPos = pos + 2;
        jumped = true;
      }
      if (ptr >= buf.length || ptr === pos) break;
      pos = ptr;
      continue;
    }
    pos += 1;
    if (pos + len > buf.length) break;
    labels.push(buf.subarray(pos, pos + len).toString("utf8"));
    pos += len;
  }
  return { name: labels.join("."), pos: endPos || pos };
}

function parseRdata(buf, type, start, rdlen) {
  const end = start + rdlen;
  try {
    switch (type) {
      case 1: {
        if (rdlen !== 4) break;
        return [buf[start], buf[start + 1], buf[start + 2], buf[start + 3]].join(".");
      }
      case 28: {
        if (rdlen !== 16) break;
        const groups = [];
        for (let i = 0; i < 16; i += 2) groups.push(buf.readUInt16BE(start + i).toString(16));
        return groups.join(":");
      }
      case 2:
      case 5:
      case 12:
      case 39:
        return readName(buf, start).name;
      case 6: {
        const mname = readName(buf, start);
        const rname = readName(buf, mname.pos);
        let p = rname.pos;
        const serial = buf.readUInt32BE(p); p += 4;
        const refresh = buf.readUInt32BE(p); p += 4;
        const retry = buf.readUInt32BE(p); p += 4;
        const expire = buf.readUInt32BE(p); p += 4;
        const minimum = buf.readUInt32BE(p);
        return `${mname.name} ${rname.name} ${serial} ${refresh} ${retry} ${expire} ${minimum}`;
      }
      case 15: {
        const pref = buf.readUInt16BE(start);
        return `${pref} ${readName(buf, start + 2).name}`;
      }
      case 16: {
        const strs = [];
        let p = start;
        while (p < end) {
          const len = buf[p];
          p += 1;
          strs.push(buf.subarray(p, Math.min(p + len, end)).toString("utf8"));
          p += len;
        }
        return strs.join("");
      }
      case 33: {
        const prio = buf.readUInt16BE(start);
        const weight = buf.readUInt16BE(start + 2);
        const port = buf.readUInt16BE(start + 4);
        const target = readName(buf, start + 6).name;
        return `${prio} ${weight} ${port} ${target}`;
      }
      case 257: {
        const flags = buf[start];
        const tagLen = buf[start + 1];
        const tag = buf.subarray(start + 2, start + 2 + tagLen).toString("utf8");
        const value = buf.subarray(start + 2 + tagLen, end).toString("utf8");
        return `${flags} ${tag} "${value}"`;
      }
      default:
        return buf.subarray(start, end).toString("hex");
    }
  } catch {
    return buf.subarray(start, Math.min(end, buf.length)).toString("hex");
  }
  return buf.subarray(start, Math.min(end, buf.length)).toString("hex");
}

export function parseDnsMessage(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) throw new Error("DNS message too short");
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);
  const ancount = buf.readUInt16BE(6);
  const nscount = buf.readUInt16BE(8);
  const arcount = buf.readUInt16BE(10);
  let pos = 12;
  for (let i = 0; i < qdcount; i++) {
    const q = readName(buf, pos);
    pos = q.pos + 4;
  }
  const records = [];
  const total = ancount + nscount + arcount;
  for (let i = 0; i < total && pos + 10 <= buf.length; i++) {
    const nameRes = readName(buf, pos);
    pos = nameRes.pos;
    if (pos + 10 > buf.length) break;
    const type = buf.readUInt16BE(pos);
    const klass = buf.readUInt16BE(pos + 2);
    const ttl = buf.readUInt32BE(pos + 4);
    const rdlen = buf.readUInt16BE(pos + 8);
    pos += 10;
    const data = parseRdata(buf, type, pos, rdlen);
    pos += rdlen;
    records.push({
      name: nameRes.name,
      type: DNS_TYPES[type] || String(type),
      class: klass === 1 ? "IN" : String(klass),
      ttl,
      data,
      section: i < ancount ? "answer" : i < ancount + nscount ? "authority" : "additional",
    });
  }
  return { id, flags, rcode: flags & 0x0f, answers: records.filter((r) => r.section === "answer"), records };
}

export function axfrQuery(nsHost, zone, timeoutMs = 12000) {
  return new Promise((resolve, reject) => {
    const id = Math.floor(Math.random() * 65535);
    const query = buildDnsQuery(zone, DNS_TYPE_CODES.AXFR, id, 0);
    const frame = Buffer.alloc(2 + query.length);
    frame.writeUInt16BE(query.length, 0);
    query.copy(frame, 2);
    const socket = net.connect({ host: nsHost, port: 53 });
    const records = [];
    let rcode = null;
    let buf = Buffer.alloc(0);
    let settled = false;
    let soaCount = 0;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch { /* noop */ }
      if (error && !records.length) reject(error);
      else resolve({ nameserver: nsHost, records, rcode, error: error ? String(error.message || error) : undefined });
    };
    const timer = setTimeout(() => finish(new Error(`AXFR timed out after ${timeoutMs}ms`)), timeoutMs);
    socket.once("connect", () => socket.write(frame));
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const len = buf.readUInt16BE(0);
        if (buf.length < 2 + len) break;
        const msgBuf = buf.subarray(2, 2 + len);
        buf = buf.subarray(2 + len);
        try {
          const msg = parseDnsMessage(msgBuf);
          rcode = msg.rcode;
          for (const rec of msg.records) {
            if (rec.section === "answer") {
              records.push(rec);
              if (rec.type === "SOA") soaCount++;
            }
          }
          if (rcode !== 0) finish(null);
          if (soaCount >= 2) finish(null);
        } catch (e) {
          finish(e);
        }
      }
    });
    socket.once("error", (e) => finish(new Error(`AXFR to ${nsHost} failed: ${e.code || e.message}`)));
    socket.once("close", () => finish(null));
  });
}
