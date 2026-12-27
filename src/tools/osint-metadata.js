import crypto from "node:crypto";
import zlib from "node:zlib";
import { defineTool } from "../registry.js";
import { DEFAULT_UA, httpRequest } from "../lib/http.js";
import { parseJpeg, parsePng, parseTiff } from "../lib/exif.js";
import { parsePdf, parseZip, parseOoxml } from "../lib/docs.js";
import { errMessage, normalizeUrl, toInt, truncate } from "../lib/util.js";

function shannonEntropy(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / buf.length; h -= p * Math.log2(p); }
  return Math.round(h * 1000) / 1000;
}

function magic(buf) {
  const hex = buf.subarray(0, 16).toString("hex");
  const ascii = buf.subarray(0, 8).toString("latin1");
  if (hex.startsWith("ffd8ff")) return "jpeg";
  if (hex.startsWith("89504e470d0a1a0a")) return "png";
  if (ascii.startsWith("GIF87a") || ascii.startsWith("GIF89a")) return "gif";
  if (ascii.startsWith("%PDF")) return "pdf";
  if (hex.startsWith("504b0304") || hex.startsWith("504b0506")) return "zip";
  if (hex.startsWith("49492a00") || hex.startsWith("4d4d002a")) return "tiff";
  if (ascii.startsWith("RIFF") && buf.subarray(8, 12).toString("latin1") === "WEBP") return "webp";
  if (ascii.startsWith("RIFF") && buf.subarray(8, 12).toString("latin1") === "WAVE") return "wav";
  if (ascii.startsWith("fLaC")) return "flac";
  if (hex.startsWith("1f8b")) return "gzip";
  if (hex.startsWith("425a68")) return "bzip2";
  if (hex.startsWith("377abcaf271c")) return "7z";
  if (hex.startsWith("526172211a0700") || hex.startsWith("526172211a0701")) return "rar";
  if (hex.startsWith("7f454c46")) return "elf";
  if (ascii.startsWith("MZ")) return "pe";
  if (ascii.startsWith("SQLite format 3")) return "sqlite";
  if (ascii.startsWith("OggS")) return "ogg";
  if (hex.startsWith("000000") && buf.subarray(4, 8).toString("latin1") === "ftyp") return "mp4/mov";
  if (hex.startsWith("1a45dfa3")) return "matroska/webm";
  if (buf.length >= 6 && buf[0] === 0 && buf[1] === 0 && buf[3] === 0 && (buf[2] === 1 || buf[2] === 2)) {
    const count = buf.readUInt16LE(4);
    if (count > 0 && count <= 64) return buf[2] === 1 ? "ico" : "cur";
  }
  if (ascii.startsWith("BM")) return "bmp";
  return "unknown";
}

function interestingStrings(buf) {
  const text = buf.subarray(0, 2_000_000).toString("latin1");
  const emails = Array.from(new Set(text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [])).slice(0, 25);
  const urls = Array.from(new Set(text.match(/https?:\/\/[^\s"'<>\\)]{6,200}/g) || [])).slice(0, 25);
  const ips = Array.from(new Set(text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])).slice(0, 25);
  const paths = Array.from(new Set(text.match(/(?:[A-Za-z]:\\|\/(?:Users|home|var|etc|opt|tmp)\/)[^\s"'<>|]{2,120}/g) || [])).slice(0, 25);
  const secretHits = [];
  if (/AKIA[0-9A-Z]{16}/.test(text)) secretHits.push("AWS access key id (AKIA...)");
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/.test(text)) secretHits.push("PEM private key block");
  if (/gh[pousr]_[A-Za-z0-9]{36}/.test(text)) secretHits.push("GitHub token (ghp_/gho_...)");
  if (/sk_live_[A-Za-z0-9]{16,}/.test(text)) secretHits.push("Stripe live secret key (sk_live_)");
  if (/xox[baprs]-[A-Za-z0-9-]{10,}/.test(text)) secretHits.push("Slack token (xox?)");
  if (/AIza[0-9A-Za-z_-]{35}/.test(text)) secretHits.push("Google API key (AIza...)");
  if (/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(text)) secretHits.push("JWT token");
  return { emails, urls, ips, paths, secret_hits: secretHits };
}

function analyzeBuffer(buf, depth = 0) {
  const kind = magic(buf);
  const out = { detected_type: kind, size_bytes: buf.length, entropy: shannonEntropy(buf) };
  if (kind === "jpeg") {
    const j = parseJpeg(buf);
    out.format_details = { jfif: j.jfif, comments: j.comments, segments: j.segments.slice(0, 25), xmp: j.xmp ? truncate(j.xmp, 4000) : undefined };
    if (j.exif) { out.exif = j.exif; if (j.exif.gps) out.gps = j.exif.gps; }
    if (j.exif_error) out.exif_error = j.exif_error;
    const exifStr = JSON.stringify(j.exif || {});
    if (/Photoshop|GIMP|Lightroom|Snapseed|PicsArt|Canva|Screenshot|MSpaint|Paint\.NET|Instagram|Snapseed/i.test(exifStr)) out.editing_hints = Array.from(new Set(exifStr.match(/Photoshop|GIMP|Lightroom|Snapseed|PicsArt|Canva|MSpaint|Paint\.NET|Instagram/gi) || []));
  } else if (kind === "png") {
    const p = parsePng(buf);
    out.format_details = { ihdr: p.ihdr, text_chunks: p.text, last_modified: p.last_modified, pixels_per_unit: p.pixels_per_unit, chunks: p.chunks.slice(0, 30) };
    if (p.exif) { out.exif = p.exif; if (p.exif.gps) out.gps = p.exif.gps; }
  } else if (kind === "tiff") {
    const t = parseTiff(buf, 0);
    if (t) { out.exif = t; if (t.gps) out.gps = t.gps; }
  } else if (kind === "webp") {
    // scan RIFF chunks for EXIF/XMP
    let i = 12;
    const chunks = [];
    while (i + 8 <= buf.length) {
      const fourcc = buf.subarray(i, i + 4).toString("latin1");
      const len = buf.readUInt32LE(i + 4);
      chunks.push({ fourcc, bytes: len });
      const data = buf.subarray(i + 8, Math.min(i + 8 + len, buf.length));
      if (fourcc === "EXIF") { try { const t = parseTiff(data, data.subarray(0, 6).toString("latin1") === "Exif\0\0" ? 6 : 0); if (t) { out.exif = t; if (t.gps) out.gps = t.gps; } } catch { /* noop */ } }
      else if (fourcc === "XMP ") out.xmp = truncate(data.toString("utf8"), 4000);
      else if (fourcc === "VP8X" && data.length >= 10) out.format_details = { canvas_width: 1 + (data[4] | (data[5] << 8) | (data[6] << 16)), canvas_height: 1 + (data[7] | (data[8] << 8) | (data[9] << 16)) };
      i += 8 + len + (len % 2);
      if (chunks.length > 30) break;
    }
    out.chunks = chunks;
  } else if (kind === "gif") {
    out.format_details = { version: buf.subarray(0, 6).toString("latin1"), width: buf.readUInt16LE(6), height: buf.readUInt16LE(8), frames_estimate: (buf.toString("latin1").match(/\x21\xf9\x04/g) || []).length };
  } else if (kind === "ico" || kind === "cur") {
    const count = buf.readUInt16LE(4);
    const images = [];
    for (let i = 0; i < Math.min(count, 16) && 6 + (i + 1) * 16 <= buf.length; i++) {
      const o = 6 + i * 16;
      const w = buf[o] || 256;
      const h = buf[o + 1] || 256;
      images.push({ width: w, height: h, colors: buf[o + 2], planes: buf.readUInt16LE(o + 4), bit_count: buf.readUInt16LE(o + 6), bytes: buf.readUInt32LE(o + 8), offset: buf.readUInt32LE(o + 12) });
    }
    out.format_details = { type: kind === "ico" ? "icon" : "cursor", image_count: count, images };
  } else if (kind === "bmp") {
    out.format_details = { width: buf.readInt32LE(18), height: buf.readInt32LE(22), bit_count: buf.readUInt16LE(28) };
  } else if (kind === "pdf") {
    Object.assign(out, parsePdf(buf));
    out.detected_type = "pdf";
  } else if (kind === "zip") {
    const z = parseZip(buf);
    out.entries = z.list.slice(0, 200);
    out.entry_count = z.list.length;
    const suspicious = z.list.filter((e) => /(^|\/)\.\.(\/|\\)|\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jar|hta|lnk)$|vbaProject|embeddings\//i.test(e.name));
    if (suspicious.length) out.suspicious_entries = suspicious.map((e) => e.name).slice(0, 30);
    const ooxml = parseOoxml(z.entries, z.list);
    if (ooxml.kind !== "unknown") { out.office = ooxml; out.detected_type = ooxml.kind; }
    else if (z.list.some((e) => /AndroidManifest\.xml$/.test(e.name))) out.detected_type = "apk";
    else if (z.list.some((e) => /\[Content_Types\]\.xml$/.test(e.name))) out.detected_type = "zip (generic OPC package)";
  } else if (kind === "gzip" && depth === 0) {
    try {
      const inner = zlib.gunzipSync(buf, { maxOutputLength: 12 * 1024 * 1024 });
      out.gzip_uncompressed_bytes = inner.length;
      out.inner = analyzeBuffer(inner, 1);
    } catch (e) { out.gzip_error = errMessage(e); }
  } else if (kind === "elf") {
    out.format_details = { class: buf[4] === 2 ? "64-bit" : "32-bit", endian: buf[5] === 2 ? "big" : "little", type: buf.readUInt16LE(16) === 3 ? "shared object (ET_DYN)" : buf.readUInt16LE(16) === 2 ? "executable (ET_EXEC)" : `type ${buf.readUInt16LE(16)}`, machine: buf.readUInt16LE(18) };
  } else if (kind === "pe") {
    const peOff = buf.length > 0x3c ? buf.readUInt32LE(0x3c) : 0;
    out.format_details = { dos_stub: buf.subarray(0x40, 0x80).toString("latin1").replace(/[^\x20-\x7e]/g, "").trim(), pe_signature: peOff + 4 <= buf.length && buf.subarray(peOff, peOff + 4).toString("latin1") === "PE\0\0", machine: peOff + 6 <= buf.length ? `0x${buf.readUInt16LE(peOff + 4).toString(16)}` : undefined };
  } else {
    const sample = buf.subarray(0, 4096).toString("utf8");
    const printable = buf.subarray(0, 4096).filter((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 128).length;
    if (buf.length && printable / Math.min(buf.length, 4096) > 0.85) {
      out.detected_type = "text";
      out.text_preview = truncate(sample, 1200);
    }
  }
  const strings = interestingStrings(buf);
  if (strings.emails.length || strings.urls.length || strings.ips.length || strings.paths.length || strings.secret_hits.length) out.interesting_strings = strings;
  return out;
}

function decodeBase64Input(raw) {
  let s = String(raw || "").trim();
  s = s.replace(/^data:[^;,]+;base64,/i, "").replace(/\s+/g, "");
  return Buffer.from(s, "base64");
}

defineTool({
  id: "file_metadata",
  label: "File metadata / EXIF / document forensics",
  group: "intel",
  brief: "Extract EXIF/GPS/PNG text/PDF info/OOXML authors from a URL or base64 file, plus hashes, entropy, magic type, embedded emails/URLs/IPs and suspicious archive entries.",
  description:
    "Forensic metadata extractor for remote or pasted files. Fetches a URL or decodes base64 (raw or data: URI, max 12 MB) and sniffs the real file type from magic bytes. Parses: JPEG EXIF (camera make/model, software, owner/serial numbers, timestamps, lens/exposure, GPS coordinates converted to decimal with map links, XMP, JFIF, comments), PNG chunks (IHDR dimensions/bit depth, tEXt/iTXt/zTXt text metadata, eXIf, tIME), TIFF EXIF, WebP EXIF/XMP, GIF/BMP basics; PDF Info dictionary + XMP metadata (title, author, creator tool, producer, dates, document IDs) + page estimate + active-content indicators (JavaScript, OpenAction, Launch, embedded files, XFA, URI actions and embedded URIs); ZIP/OOXML (docx/xlsx/pptx: creator, last modified by, company, manager, application/version, revision, template, created/modified timestamps, custom properties, docx text preview, xlsx sheet names and shared strings, pptx slide text, macro/embedded object detection; suspicious archive entries like path traversal or executables). Always returns MD5/SHA-1/SHA-256, size, Shannon entropy (packed/encrypted hint), embedded email addresses, URLs, IPs, filesystem paths and leaked-secret signatures (AWS, GitHub, Stripe, Slack, Google, PEM keys, JWTs).",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "URL of the file to analyze" },
      base64: { type: "string", description: "Base64-encoded file content (raw or data URI) — alternative to url" },
      max_bytes: { type: "integer", description: "Max download size in bytes (default 8000000, max 12000000)" },
      timeout_ms: { type: "integer", description: "Download timeout ms (default 20000, max 40000)" },
    },
  },
  timeoutMs: 60000,
  async execute(args) {
    if (!args.url && !args.base64) throw new Error("provide url or base64");
    let buf;
    let source;
    if (args.url) {
      const url = normalizeUrl(args.url);
      const maxBytes = toInt(args.max_bytes, 8000000, 100000, 12000000);
      const timeoutMs = toInt(args.timeout_ms, 20000, 5000, 40000);
      const res = await httpRequest(url.toString(), { timeoutMs, maxBytes, followRedirects: true, maxRedirects: 5, insecure: false, headers: { "User-Agent": DEFAULT_UA, Accept: "*/*" } });
      if (res.status >= 400) throw new Error(`download failed with HTTP ${res.status} (${url})`);
      buf = res.bodyBuffer;
      source = { url: url.toString(), final_url: res.finalUrl, http_status: res.status, content_type: res.headers["content-type"], content_disposition: res.headers["content-disposition"], last_modified: res.headers["last-modified"], server: res.headers.server };
      if (!buf?.length) throw new Error("downloaded file is empty");
    } else {
      buf = decodeBase64Input(args.base64);
      if (!buf.length) throw new Error("base64 input decoded to 0 bytes");
      if (buf.length > 12000000) throw new Error(`file too large (${buf.length} bytes; max 12000000)`);
      source = { input: "base64" };
    }
    const analysis = analyzeBuffer(buf);
    return {
      source,
      hashes: { md5: crypto.createHash("md5").update(buf).digest("hex"), sha1: crypto.createHash("sha1").update(buf).digest("hex"), sha256: crypto.createHash("sha256").update(buf).digest("hex") },
      ...analysis,
      note: "Metadata extraction only — no file is executed or written to disk.",
    };
  },
});
