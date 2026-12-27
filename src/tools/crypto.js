import crypto from "node:crypto";
import zlib from "node:zlib";
import { defineTool } from "../registry.js";
import { PASSWORDS } from "../lib/wordlists.js";
import { base64UrlDecode, base64UrlEncode, truncate, unique } from "../lib/util.js";

/* ------------------------------ crypto_transform -------------------------- */

const AES_KDF_SALT_BYTES = 16;

function xorBuf(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i % b.length];
  return out;
}

function parseKeyBytes(key) {
  const k = String(key ?? "");
  if (k.startsWith("hex:")) {
    const hex = k.slice(4).replace(/[^0-9a-f]/gi, "");
    if (!hex.length || hex.length % 2) throw new Error("xor key hex: must have an even number of hex digits");
    return Buffer.from(hex, "hex");
  }
  if (k.startsWith("base64:")) return Buffer.from(k.slice(7), "base64");
  if (!k.length) throw new Error("key is required for this operation");
  return Buffer.from(k, "utf8");
}

function aesEncrypt(plaintext, passphrase, mode) {
  const salt = crypto.randomBytes(AES_KDF_SALT_BYTES);
  const key = crypto.scryptSync(String(passphrase), salt, 32, { N: 16384, r: 8, p: 1 });
  if (mode === "gcm") {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
    return `nyx1:gcm:${salt.toString("base64")}:${iv.toString("base64")}:${c.getAuthTag().toString("base64")}:${ct.toString("base64")}`;
  }
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv("aes-256-cbc", key, iv);
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return `nyx1:cbc:${salt.toString("base64")}:${iv.toString("base64")}:${ct.toString("base64")}`;
}

function aesDecrypt(token, passphrase) {
  const p = String(token).trim().split(":");
  if (p[0] !== "nyx1") throw new Error("input is not in nyx1 AES format (encrypt first with this tool)");
  const mode = p[1];
  const salt = Buffer.from(p[2], "base64");
  const key = crypto.scryptSync(String(passphrase), salt, 32, { N: 16384, r: 8, p: 1 });
  if (mode === "gcm") {
    const iv = Buffer.from(p[3], "base64");
    const tag = Buffer.from(p[4], "base64");
    const ct = Buffer.from(p[5] || "", "base64");
    const d = crypto.createDecipheriv("aes-256-gcm", key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString("utf8");
  }
  if (mode === "cbc") {
    const iv = Buffer.from(p[3], "base64");
    const ct = Buffer.from(p[4] || "", "base64");
    const d = crypto.createDecipheriv("aes-256-cbc", key, iv);
    return Buffer.concat([d.update(ct), d.final()]).toString("utf8");
  }
  throw new Error(`unknown nyx1 mode ${mode}`);
}

function decodeBase64Loose(s) {
  const clean = String(s).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 ? "=".repeat(4 - (clean.length % 4)) : "";
  return Buffer.from(clean + pad, "base64");
}

const HTML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", "#39": "'" };

defineTool({
  id: "crypto_transform",
  label: "Encode / decode / transform",
  group: "crypto",
  brief: "Base64/URL/HTML/hex/ROT13/binary/XOR/AES-256-GCM-CBC encode, decode and cipher operations on text.",
  description:
    "Multi-purpose encoding, decoding and cipher tool. Operations: base64_encode/decode, base64url_encode/decode, hex_encode/decode, url_encode/decode, html_encode/decode, rot13, reverse, binary_encode/decode, gzip_encode/decode (base64), xor (repeating key, text or hex: prefix), aes_encrypt/aes_decrypt (AES-256-GCM or CBC with scrypt key derivation, nyx1 serialized format), jwt_decode (decode header/payload without verification), and hash (md5/sha1/sha256/sha512/sha3). Handles arbitrary UTF-8.",
  parameters: {
    type: "object",
    properties: {
      operation: { type: "string", enum: ["base64_encode", "base64_decode", "base64url_encode", "base64url_decode", "hex_encode", "hex_decode", "url_encode", "url_decode", "html_encode", "html_decode", "rot13", "reverse", "binary_encode", "binary_decode", "gzip_encode", "gzip_decode", "xor", "aes_encrypt", "aes_decrypt", "jwt_decode", "hash"], description: "Operation to perform" },
      input: { type: "string", description: "Input text" },
      key: { type: "string", description: "Key/passphrase for xor, aes_encrypt, aes_decrypt" },
      mode: { type: "string", enum: ["gcm", "cbc"], description: "AES mode for aes_encrypt (default gcm)" },
      algorithm: { type: "string", description: "Hash algorithm for operation=hash (default sha256)" },
    },
    required: ["operation", "input"],
  },
  timeoutMs: 20000,
  async execute(args) {
    const op = String(args.operation || "").toLowerCase();
    const input = String(args.input ?? "");
    let out;
    let output_encoding = "utf8";
    switch (op) {
      case "base64_encode": out = Buffer.from(input, "utf8").toString("base64"); break;
      case "base64_decode": out = decodeBase64Loose(input).toString("utf8"); break;
      case "base64url_encode": out = base64UrlEncode(Buffer.from(input, "utf8")); break;
      case "base64url_decode": out = base64UrlDecode(input).toString("utf8"); break;
      case "hex_encode": out = Buffer.from(input, "utf8").toString("hex"); break;
      case "hex_decode": { const h = input.replace(/[^0-9a-f]/gi, ""); if (h.length % 2) throw new Error("hex input has an odd number of digits"); out = Buffer.from(h, "hex").toString("utf8"); break; }
      case "url_encode": out = encodeURIComponent(input); break;
      case "url_decode": out = decodeURIComponent(input.replace(/\+/g, " ")); break;
      case "html_encode": out = input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); break;
      case "html_decode": out = input.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e) => {
        if (e[0] === "#") {
          const code = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
          return Number.isFinite(code) ? String.fromCodePoint(code) : m;
        }
        return HTML_ENTITIES[e.toLowerCase()] ?? m;
      }); break;
      case "rot13": out = input.replace(/[a-z]/gi, (c) => { const code = c.charCodeAt(0); const base = code >= 97 ? 97 : 65; return String.fromCharCode(base + ((code - base + 13) % 26)); }); break;
      case "reverse": out = Array.from(input).reverse().join(""); break;
      case "binary_encode": out = Array.from(Buffer.from(input, "utf8")).map((b) => b.toString(2).padStart(8, "0")).join(" "); break;
      case "binary_decode": { const bits = input.replace(/[^01]/g, ""); if (bits.length % 8) throw new Error("binary input length must be a multiple of 8 bits"); const bytes = []; for (let i = 0; i < bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2)); out = Buffer.from(bytes).toString("utf8"); break; }
      case "gzip_encode": out = zlib.gzipSync(Buffer.from(input, "utf8")).toString("base64"); output_encoding = "base64 (gzip)"; break;
      case "gzip_decode": out = zlib.gunzipSync(Buffer.from(input.trim(), "base64")).toString("utf8"); break;
      case "xor": {
        const key = parseKeyBytes(args.key);
        const buf = xorBuf(Buffer.from(input, "utf8"), key);
        const printable = buf.every((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127));
        if (printable) out = buf.toString("utf8");
        else { out = buf.toString("hex"); output_encoding = "hex (non-printable bytes)"; }
        break;
      }
      case "aes_encrypt": if (!args.key) throw new Error("key is required for aes_encrypt"); out = aesEncrypt(input, args.key, args.mode === "cbc" ? "cbc" : "gcm"); break;
      case "aes_decrypt": if (!args.key) throw new Error("key is required for aes_decrypt"); out = aesDecrypt(input, args.key); break;
      case "jwt_decode": {
        const parts = input.replace(/^Bearer\s+/i, "").trim().split(".");
        if (parts.length < 2) throw new Error("not a JWT (need header.payload.signature)");
        const dec = (s) => { try { return JSON.parse(base64UrlDecode(s).toString("utf8")); } catch { return base64UrlDecode(s).toString("utf8"); } };
        return { operation: op, header: dec(parts[0]), payload: dec(parts[1]), signature: parts[2] || "", signature_present: !!parts[2], decoded: true };
      }
      case "hash": {
        const alg = String(args.algorithm || "sha256").toLowerCase();
        if (!crypto.getHashes().includes(alg)) throw new Error(`unsupported hash algorithm: ${alg}`);
        out = crypto.createHash(alg).update(input).digest("hex");
        output_encoding = "hex";
        break;
      }
      default:
        throw new Error(`unknown operation: ${op}`);
    }
    return { operation: op, input_length: input.length, output: truncate(String(out), 200000), output_length: String(out).length, output_encoding };
  },
});

/* -------------------------------- hash_identify --------------------------- */

const HASH_SIGNATURES = [
  { re: /^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/, hashes: ["bcrypt"], hashcat: 3200, note: "bcrypt (cost factor in format)" },
  { re: /^\$argon2(id|i|d)\$/, hashes: ["argon2"], note: "Argon2" },
  { re: /^\$6\$[^\s]{1,16}\$/, hashes: ["sha512crypt"], hashcat: 1800, note: "SHA-512 crypt (Linux /etc/shadow)" },
  { re: /^\$5\$[^\s]{1,16}\$/, hashes: ["sha256crypt"], hashcat: 7400, note: "SHA-256 crypt (Linux /etc/shadow)" },
  { re: /^\$1\$[^\s]{1,8}\$/, hashes: ["md5crypt"], hashcat: 500, note: "MD5 crypt (Linux /etc/shadow)" },
  { re: /^\$y\$/, hashes: ["yescrypt"], hashcat: null, note: "yescrypt (default modern Linux)" },
  { re: /^\$7\$/, hashes: ["scrypt"], note: "scrypt (Cisco/Openwall)" },
  { re: /^\$pbkdf2-sha256\$/, hashes: ["pbkdf2-sha256"] },
  { re: /^\{(SSHA|SHA|MD5|SMD5)\}/i, hashes: ["LDAP salted hash"], note: "LDAP-style hash" },
  { re: /^[0-9a-f]{32}$/i, hashes: ["MD5", "NTLM", "MD4", "LM (half)", "SHA-256 (truncated?)", "MD5crypt-like"], hashcat: [0, 1000, 900], note: "32 hex chars — most likely MD5 (0) or NTLM (1000)" },
  { re: /^[0-9a-f]{40}$/i, hashes: ["SHA-1", "MySQL5.x (with salt?)", "RIPEMD-160"], hashcat: [100, 150], note: "40 hex chars — SHA-1 (100)" },
  { re: /^[0-9a-f]{48}$/i, hashes: ["SHA-1 (192-bit?)", "Tiger-192"], hashcat: null },
  { re: /^[0-9a-f]{56}$/i, hashes: ["SHA-224"], hashcat: 1300 },
  { re: /^[0-9a-f]{64}$/i, hashes: ["SHA-256", "SHA3-256", "BLAKE2s-256"], hashcat: [1400, 17400], note: "64 hex chars — SHA-256 (1400) most likely" },
  { re: /^[0-9a-f]{96}$/i, hashes: ["SHA-384"], hashcat: 10800 },
  { re: /^[0-9a-f]{128}$/i, hashes: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"], hashcat: [1700, 17600], note: "128 hex chars — SHA-512 (1700) most likely" },
  { re: /^[A-Za-z0-9+/]{27}=?$/, hashes: ["bcrypt base64 (24 bytes?)", "MD5 base64"], note: "base64-ish 27 chars" },
  { re: /^[0-9a-f]{16}$/i, hashes: ["MySQL323", "DES (half)", "CRC-64"], hashcat: [200] },
  { re: /^[A-Za-z0-9+/]{43}=?$/, hashes: ["SHA-256 base64"], note: "base64 SHA-256" },
  { re: /^[A-Za-z0-9+/]{86}==$/, hashes: ["SHA-512 base64"], note: "base64 SHA-512" },
  { re: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, hashes: ["UUID (not a hash)"], note: "UUID — not a password hash" },
];

defineTool({
  id: "hash_identify",
  label: "Hash identifier",
  group: "crypto",
  brief: "Identify hash type from length/charset/prefix with Hashcat mode hints (MD5, NTLM, SHA-1/256/512, bcrypt, argon2, crypt formats).",
  description:
    "Identify an unknown hash string. Matches against prefixed formats (bcrypt $2*, Argon2, sha512crypt $6$, sha256crypt $5$, md5crypt $1$, yescrypt $y$, scrypt $7$, PBKDF2, LDAP) and raw hex/base64 formats by length and charset (MD5/NTLM 32 hex, SHA-1 40, SHA-224 56, SHA-256 64, SHA-384 96, SHA-512 128, MySQL323 16, base64 variants, UUID). Returns candidate algorithms with Hashcat mode numbers and notes.",
  parameters: {
    type: "object",
    properties: {
      hash: { type: "string", description: "Hash string to identify" },
    },
    required: ["hash"],
  },
  timeoutMs: 10000,
  async execute(args) {
    const h = String(args.hash || "").trim();
    if (!h) throw new Error("hash is required");
    const matches = HASH_SIGNATURES.filter((s) => s.re.test(h)).map((s) => ({ algorithm: s.hashes[0], candidates: s.hashes, hashcat_modes: s.hashcat ?? undefined, note: s.note }));
    return {
      hash_preview: h.length > 96 ? h.slice(0, 48) + "…" + h.slice(-24) : h,
      length: h.length,
      charset: /^[0-9a-f]+$/i.test(h) ? "hex" : /^[A-Za-z0-9+/=]+$/.test(h) ? "base64" : "printable/structured",
      matches: matches.length ? matches : [{ algorithm: "unknown", note: "no known signature matched; check for truncation, salting or custom format" }],
      likely: matches[0]?.algorithm || "unknown",
    };
  },
});

/* --------------------------------- hash_crack ----------------------------- */

const CRACK_ALGS_BY_LEN = {
  32: ["md5"],
  40: ["sha1"],
  56: ["sha224"],
  64: ["sha256", "sha3-256"],
  96: ["sha384"],
  128: ["sha512", "sha3-512", "blake2b512"],
};

const ALL_CRACK_ALGS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512", "ripemd160", "blake2b512", "blake2s256"];

function mutateBase(w) {
  const out = new Set([w, w.toLowerCase(), w.toUpperCase(), w.charAt(0).toUpperCase() + w.slice(1)]);
  const years = ["2020", "2021", "2022", "2023", "2024", "2025", "2026"];
  const suffixes = ["!", "@", "#", "1", "12", "123", "1234", "12345", "123456", "2024", "2025", "2026", "!@#", "007", "69", "00"];
  for (const b of Array.from(out)) {
    for (const s of suffixes) out.add(b + s);
    for (const y of years) out.add(b + y);
  }
  return out;
}

defineTool({
  id: "hash_crack",
  label: "Hash dictionary cracker",
  group: "crypto",
  brief: "Crack MD5/SHA-1/SHA-2/SHA-3/RIPEMD/BLAKE2 hashes with built-in 400+ password list, custom wordlist, and mutations (case, digits, years, symbols).",
  description:
    "Dictionary and rule-based cracker for raw (unsalted hex) hashes. Auto-detects candidate algorithms from hash length (32=MD5, 40=SHA-1, 56=SHA-224, 64=SHA-256/SHA3-256, 96=SHA-384, 128=SHA-512/SHA3-512/BLAKE2b-512) or uses the specified algorithm(s). Candidates come from an optional custom wordlist (comma/newline separated), the built-in 400-entry common-password list, and mutations: lowercase/uppercase/capitalize, appended 0-999 (bounded), years 2020-2026, and common symbols/sequences. Reports the plaintext, algorithm, attempts and timing. Note: bcrypt/argon2/crypt-style hashes are not supported here — use hashcat/john for those.",
  parameters: {
    type: "object",
    properties: {
      hash: { type: "string", description: "Hex hash to crack" },
      algorithm: { type: "string", description: "Optional algorithm (md5, sha1, sha256, sha512, sha3-256, sha3-512, ripemd160, blake2b512, blake2s256, sha224, sha384); default auto-detect by length" },
      wordlist: { type: "string", description: "Optional custom candidates (comma/newline separated)" },
      digits: { type: "boolean", description: "Append 0-999 to dictionary words (default true)" },
      max_candidates: { type: "integer", description: "Candidate budget (default 400000, max 2000000)" },
    },
    required: ["hash"],
  },
  timeoutMs: 60000,
  async execute(args) {
    const target = String(args.hash || "").trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(target) || target.length % 2) throw new Error("hash must be hexadecimal (unsalted raw digest)");
    let algs;
    if (args.algorithm) {
      algs = [String(args.algorithm).toLowerCase()];
      if (!ALL_CRACK_ALGS.includes(algs[0]) || !crypto.getHashes().includes(algs[0])) throw new Error(`unsupported algorithm: ${args.algorithm}`);
      if (crypto.createHash(algs[0]).digest("hex").length !== target.length) throw new Error(`hash length ${target.length} does not match ${algs[0]}`);
    } else {
      algs = (CRACK_ALGS_BY_LEN[target.length] || []).filter((a) => crypto.getHashes().includes(a));
      if (!algs.length) throw new Error(`no supported algorithm for a ${target.length}-hex hash`);
    }
    const custom = typeof args.wordlist === "string" && args.wordlist.trim() ? args.wordlist.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean) : [];
    const baseWords = unique([...custom, ...PASSWORDS]);
    const candidates = [];
    const seen = new Set();
    const push = (c) => { if (c && !seen.has(c)) { seen.add(c); candidates.push(c); } };
    for (const w of baseWords) push(w);
    for (const w of baseWords) {
      const cap = w.charAt(0).toUpperCase() + w.slice(1);
      push(cap); push(w.toUpperCase());
      for (const s of ["1", "12", "123", "1234", "12345", "123456", "!", "@", "#", "2024", "2025", "2026", "00", "007"]) { push(w + s); push(cap + s); }
    }
    if (args.digits !== false) {
      const budget = Math.min(baseWords.length, 160);
      for (let i = 0; i < budget; i++) {
        const w = baseWords[i];
        for (let d = 0; d < 1000; d++) push(w + d);
        if (candidates.length > 120000) break;
      }
    }
    const maxCandidates = Math.min(candidates.length, Number(args.max_candidates) > 0 ? Math.trunc(Number(args.max_candidates)) : 400000);
    const started = Date.now();
    let attempts = 0;
    let found = null;
    let foundAlg = null;
    for (let i = 0; i < maxCandidates && !found; i++) {
      const c = candidates[i];
      for (const alg of algs) {
        attempts++;
        const digest = crypto.createHash(alg).update(c, "utf8").digest("hex");
        if (digest === target) { found = c; foundAlg = alg; break; }
      }
    }
    return {
      hash: target,
      algorithms_tried: algs,
      candidate_budget: maxCandidates,
      candidates_generated: candidates.length,
      attempts,
      found: found != null,
      password: found ?? undefined,
      algorithm: foundAlg ?? undefined,
      elapsed_ms: Date.now() - started,
      note: found == null ? "not found within candidate budget — supply a larger wordlist (e.g. rockyou) via wordlist for better coverage" : undefined,
    };
  },
});

/* --------------------------------- hmac_compute --------------------------- */

defineTool({
  id: "hmac_compute",
  label: "HMAC calculator",
  group: "crypto",
  brief: "Compute HMAC (sha256 default, sha1/sha512/md5/etc.) for a message and key, with hex/base64/base64url outputs and optional verification.",
  description:
    "Compute an HMAC over a message using a secret key and any Node-supported hash (default sha256). Returns hex, base64 and base64url digests. If `expected` is provided, performs a timing-safe comparison and reports whether it matches (useful for verifying webhook signatures, JWT HS256 signing input, API request signing). Also supports raw key bytes via 'hex:<...>' prefix.",
  parameters: {
    type: "object",
    properties: {
      key: { type: "string", description: "Secret key (prefix with hex: for raw bytes)" },
      message: { type: "string", description: "Message / signing input" },
      algorithm: { type: "string", description: "Hash algorithm (default sha256)" },
      expected: { type: "string", description: "Optional expected signature (hex or base64) to verify" },
    },
    required: ["key", "message"],
  },
  timeoutMs: 10000,
  async execute(args) {
    const alg = String(args.algorithm || "sha256").toLowerCase();
    if (!crypto.getHashes().includes(alg)) throw new Error(`unsupported algorithm: ${alg}`);
    const key = String(args.key ?? "").startsWith("hex:") ? Buffer.from(String(args.key).slice(4), "hex") : Buffer.from(String(args.key ?? ""), "utf8");
    const digest = crypto.createHmac(alg, key).update(String(args.message ?? ""), "utf8").digest();
    const out = {
      algorithm: alg,
      key_bytes: key.length,
      message_bytes: Buffer.byteLength(String(args.message ?? ""), "utf8"),
      hex: digest.toString("hex"),
      base64: digest.toString("base64"),
      base64url: digest.toString("base64url"),
    };
    if (args.expected) {
      const exp = String(args.expected).trim();
      const expBuf = /^[0-9a-f]+$/i.test(exp) && exp.length === digest.length * 2 ? Buffer.from(exp, "hex") : Buffer.from(exp.replace(/-/g, "+").replace(/_/g, "/"), "base64");
      out.expected_length_matches = expBuf.length === digest.length;
      out.verified = expBuf.length === digest.length && crypto.timingSafeEqual(expBuf, digest);
      if (!out.verified && expBuf.length === digest.length && expBuf.toString("hex") === digest.toString("hex").toUpperCase().toLowerCase()) out.verified = true;
    }
    return out;
  },
});
