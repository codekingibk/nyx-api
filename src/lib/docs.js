import zlib from "node:zlib";

/* ----------------------------------- PDF ---------------------------------- */

function decodePdfString(s) {
  return String(s || "")
    .replace(/\\([nrtbf()\\])/g, (m, c) => ({ n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "(": "(", ")": ")", "\\": "\\" }[c] || c))
    .replace(/\\(\d{1,3})/g, (m, o) => String.fromCharCode(parseInt(o, 8)))
    .replace(/\r?\n/g, " ")
    .trim();
}

function pdfHexToString(hex) {
  const clean = String(hex || "").replace(/[^0-9a-f]/gi, "");
  if (!clean) return "";
  if (clean.length % 2) return "";
  const buf = Buffer.from(clean, "hex");
  // UTF-16BE BOM
  if (buf[0] === 0xfe && buf[1] === 0xff) return buf.subarray(2).toString("utf16le").replace(/\0/g, "");
  let ascii = true;
  for (const b of buf) if (b < 9 || (b > 13 && b < 32) || b > 126) { ascii = false; break; }
  return ascii ? buf.toString("latin1") : buf.toString("utf16le").replace(/\0/g, "");
}

function pdfToString(v) {
  const s = String(v || "").trim();
  if (s.startsWith("<")) return pdfHexToString(s);
  if (s.startsWith("(")) return decodePdfString(s.slice(1, -1));
  return s;
}

function extractPdfInfo(text, key) {
  const re = new RegExp(`/${key}\\s*(\\([^)]*(?:\\\\.[^)]*)*\\)|<[0-9A-Fa-f\\s]+>)`);
  const m = text.match(re);
  if (!m) return undefined;
  const v = pdfToString(m[1]);
  return v.length > 400 ? v.slice(0, 400) + "…" : v;
}

export function parsePdf(buf) {
  const text = buf.toString("latin1");
  const out = { format: "PDF", version: text.match(/^%PDF-(\d\.\d)/)?.[1], info: {}, xmp: {}, indicators: {}, encrypted: /\/Encrypt\s/.test(text) };
  for (const key of ["Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate", "Trapped"]) {
    const v = extractPdfInfo(text, key);
    if (v) out.info[key] = v;
  }
  const xmpStart = text.indexOf("<x:xmpmeta");
  const xmpEnd = text.indexOf("</x:xmpmeta>", xmpStart);
  if (xmpStart >= 0 && xmpEnd > xmpStart) {
    const xmp = text.slice(xmpStart, xmpEnd + 12);
    out.xmp_raw = xmp.slice(0, 6000);
    const tag = (name) => {
      const m = xmp.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, "i"));
      return m ? m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() : undefined;
    };
    const pick = {
      title: tag("dc:title"), creator: tag("dc:creator"), description: tag("dc:description"), subject: tag("dc:subject"),
      create_date: tag("xmp:CreateDate"), modify_date: tag("xmp:ModifyDate"), metadata_date: tag("xmp:MetadataDate"),
      creator_tool: tag("xmp:CreatorTool"), producer: tag("pdf:Producer"), keywords: tag("pdf:Keywords"),
      document_id: tag("xmpMM:DocumentID"), instance_id: tag("xmpMM:InstanceID"), original_document_id: tag("xmpMM:OriginalDocumentID"),
      authors_position: tag("photoshop:AuthorsPosition"), caption_writer: tag("photoshop:CaptionWriter"), credit: tag("photoshop:Credit"),
      source: tag("photoshop:Source"), headline: tag("photoshop:Headline"), city: tag("photoshop:City"), country: tag("photoshop:Country"),
    };
    for (const [k, v] of Object.entries(pick)) if (v) out.xmp[k] = v;
  }
  const count = (re) => (text.match(re) || []).length;
  out.page_count_estimate = count(/\/Type\s*\/Page[^s]/g);
  out.indicators = {
    javascript: count(/\/JavaScript\b|\/JS\s*[\(\[]|\/JS\s*<\/|\/JS\s+\d+\s+\d+\s+R/g),
    open_action: count(/\/OpenAction\b/g),
    additional_actions: count(/\/AA\s*<<|\/AA\s+\d+\s+\d+\s+R/g),
    launch_actions: count(/\/Launch\b/g),
    embedded_files: count(/\/EmbeddedFile\b/g),
    uri_actions: count(/\/URI\s*\(/g),
    rich_media: count(/\/RichMedia\b/g),
    acroform: count(/\/AcroForm\b/g),
    xfa: count(/\/XFA\b/g),
    objects: count(/\d+\s+\d+\s+obj\b/g),
  };
  const urls = Array.from(new Set(Array.from(text.matchAll(/\/URI\s*\(([^)]{3,300})\)/g)).map((m) => m[1]))).slice(0, 30);
  if (urls.length) out.embedded_uris = urls;
  return out;
}

/* ------------------------------ ZIP / OOXML ------------------------------- */

export function parseZip(buf) {
  const entries = new Map();
  const list = [];
  let off = 0;
  while (off + 30 <= buf.length) {
    if (buf.readUInt32LE(off) !== 0x04034b50) break;
    const flags = buf.readUInt16LE(off + 6);
    const method = buf.readUInt16LE(off + 8);
    const modTime = buf.readUInt16LE(off + 10);
    const modDate = buf.readUInt16LE(off + 12);
    const crc = buf.readUInt32LE(off + 14);
    let compSize = buf.readUInt32LE(off + 18);
    let uncompSize = buf.readUInt32LE(off + 22);
    const nameLen = buf.readUInt16LE(off + 26);
    const extraLen = buf.readUInt16LE(off + 28);
    const nameStart = off + 30;
    const name = buf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    const dataStart = nameStart + nameLen + extraLen;
    // ZIP64 sizes in extra field? (rare for forensic docs) fall back to central dir-less stop
    if (compSize === 0xffffffff || uncompSize === 0xffffffff) {
      // locate data descriptor / next header not supported; attempt scan for central directory
      const cd = buf.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
      if (cd > 0) break;
    }
    const dataEnd = dataStart + compSize;
    if (dataEnd > buf.length || nameLen === 0 || nameLen > 1024) break;
    const comp = buf.subarray(dataStart, dataEnd);
    let content = null;
    if (compSize < 4 * 1024 * 1024 && uncompSize < 8 * 1024 * 1024) {
      try {
        if (method === 0) content = Buffer.from(comp);
        else if (method === 8) content = zlib.inflateRawSync(comp);
      } catch { /* keep null */ }
    }
    const dosDate = new Date(1980 + (modDate >> 9), ((modDate >> 5) & 0x0f) - 1, modDate & 0x1f, modTime >> 11, (modTime >> 5) & 0x3f, (modTime & 0x1f) * 2);
    list.push({ name, bytes: uncompSize, compressed_bytes: compSize, method: method === 8 ? "deflate" : method === 0 ? "stored" : String(method), modified: Number.isFinite(dosDate.getTime()) ? dosDate.toISOString() : undefined, encrypted: (flags & 1) === 1 });
    if (content) entries.set(name, content);
    off = dataEnd;
    if (list.length > 800) break;
  }
  return { entries, list };
}

export function parseOoxml(entries, list) {
  const readXml = (name) => entries.get(name)?.toString("utf8");
  const xmlTag = (xml, tag) => {
    if (!xml) return undefined;
    const m = xml.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "i"));
    return m ? m[1].replace(/<[^>]+>/g, "").trim() || undefined : undefined;
  };
  const out = { kind: "unknown", properties: {}, app: {}, custom: {}, preview: undefined };
  const names = list.map((e) => e.name);
  const has = (n) => names.includes(n);
  if (has("word/document.xml")) out.kind = "docx";
  else if (has("xl/workbook.xml")) out.kind = "xlsx";
  else if (has("ppt/presentation.xml")) out.kind = "pptx";
  else if (has("META-INF/manifest.xml")) out.kind = "odf";
  if (out.kind === "unknown") return out;
  const core = readXml("docProps/core.xml");
  out.properties = {
    title: xmlTag(core, "dc:title"), subject: xmlTag(core, "dc:subject"), creator: xmlTag(core, "dc:creator"),
    keywords: xmlTag(core, "cp:keywords"), description: xmlTag(core, "dc:description"), last_modified_by: xmlTag(core, "cp:lastModifiedBy"),
    revision: xmlTag(core, "cp:revision"), created: xmlTag(core, "dcterms:created"), modified: xmlTag(core, "dcterms:modified"),
    category: xmlTag(core, "cp:category"), content_status: xmlTag(core, "cp:contentStatus"), identifier: xmlTag(core, "dc:identifier"), language: xmlTag(core, "dc:language"), version: xmlTag(core, "cp:version"),
  };
  const app = readXml("docProps/app.xml");
  out.app = {
    application: xmlTag(app, "Application"), app_version: xmlTag(app, "AppVersion"), company: xmlTag(app, "Company"), manager: xmlTag(app, "Manager"),
    template: xmlTag(app, "Template"), total_time_minutes: xmlTag(app, "TotalTime"), pages: xmlTag(app, "Pages"), words: xmlTag(app, "Words"),
    characters: xmlTag(app, "Characters"), lines: xmlTag(app, "Lines"), paragraphs: xmlTag(app, "Paragraphs"), slides: xmlTag(app, "Slides"),
    notes: xmlTag(app, "Notes"), hidden_slides: xmlTag(app, "HiddenSlides"), hyperlink_base: xmlTag(app, "HyperlinkBase"), shared_doc: xmlTag(app, "SharedDoc"), links_up_to_date: xmlTag(app, "LinksUpToDate"),
  };
  const custom = readXml("docProps/custom.xml");
  if (custom) {
    for (const m of custom.matchAll(/<property[^>]*name="([^"]+)"[^>]*>[\s\S]*?<vt:(\w+)[^>]*>([\s\S]*?)<\/vt:\2>/g)) {
      out.custom[m[1]] = m[3].replace(/<[^>]+>/g, "").trim();
    }
  }
  // clean undefined keys
  for (const k of Object.keys(out.properties)) if (out.properties[k] === undefined) delete out.properties[k];
  for (const k of Object.keys(out.app)) if (out.app[k] === undefined) delete out.app[k];
  if (out.kind === "docx") {
    const doc = readXml("word/document.xml");
    if (doc) {
      const text = doc.replace(/<w:instrText[\s\S]*?<\/w:instrText>/g, " ").replace(/<w:instrText[^>]*\/>/g, " ").replace(/<\/w:p>/g, "\n").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/[ \t]+/g, " ").replace(/\n\s*\n/g, "\n").trim();
      out.preview = text.slice(0, 1800);
      out.doc_text_length = text.length;
    }
    const headers = names.filter((n) => /^word\/(header|footer)\d*\.xml$/.test(n));
    if (headers.length) out.headers_footers = headers;
    if (names.some((n) => /^word\/embeddings\//.test(n))) out.embedded_objects = names.filter((n) => /^word\/embeddings\//.test(n));
    if (names.some((n) => /^word\/vbaProject\.bin$/i.test(n))) out.has_macros = true;
  } else if (out.kind === "xlsx") {
    const wb = readXml("xl/workbook.xml");
    if (wb) out.sheets = Array.from(wb.matchAll(/<sheet[^>]*name="([^"]+)"/g)).map((m) => m[1]).slice(0, 60);
    const ss = entries.get("xl/sharedStrings.xml")?.toString("utf8");
    if (ss) out.shared_strings_preview = Array.from(ss.matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)).map((m) => m[1]).slice(0, 40).join(" | ").slice(0, 1200);
    const ext = names.filter((n) => /externalLinks|vbaProject|embeddings|macros/i.test(n));
    if (ext.length) out.active_content_parts = ext;
    if (names.some((n) => /xl\/vbaProject\.bin/i.test(n))) out.has_macros = true;
  } else if (out.kind === "pptx") {
    const pres = readXml("ppt/presentation.xml");
    if (pres) out.slide_count = (pres.match(/<p:sldId\b/g) || []).length;
    const slides = names.filter((n) => /^ppt\/slides\/slide\d+\.xml$/.test(n)).sort((a, b) => Number(a.match(/\d+/)[0]) - Number(b.match(/\d+/)[0]));
    out.slides_text = slides.slice(0, 30).map((n) => {
      const xml = entries.get(n)?.toString("utf8") || "";
      const t = Array.from(xml.matchAll(/<a:t>([\s\S]*?)<\/a:t>/g)).map((m) => m[1]).join(" ").trim();
      return { slide: n.match(/\d+/)[0], text: t.slice(0, 400) };
    }).filter((s) => s.text);
  }
  return out;
}
