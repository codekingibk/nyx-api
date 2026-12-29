// Skillbook: the Decepticon SKILL.md playbook library (Apache-2.0) vendored under
// src/skills/ and loaded on demand by the agent through skill_search / load_skill.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SKILLS_ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "skills");
export const MAX_SKILL_CHARS = 60000;
export const SKILL_ADAPT_NOTE =
  "This playbook is from the Decepticon library (Apache-2.0), vendored for NYX. Read `bash` as kali_exec, " +
  "`skill_search` / `load_skill` as these NYX tools, and `read_file` / `write_file` / `ls` as files on the Kali box. " +
  "Decepticon-only agents and graph tools (task, opplan*, kg_*, ops_*, metasploit/browser MCP tools) do not exist here: " +
  "run the equivalent command through kali_exec or use the matching NYX API tool instead.";

function unwrap(v) {
  let s = String(v ?? "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const q = s[0];
    s = s.slice(1, -1);
    if (q === '"') {
      s = s.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
    } else {
      s = s.replace(/''/g, "'");
    }
  }
  return s.trim();
}

function foldBlock(lines, style) {
  const nonEmpty = lines.filter((l) => l.trim() !== "");
  if (!nonEmpty.length) return "";
  const minIndent = Math.min(...nonEmpty.map((l) => l.match(/^ */)[0].length));
  const stripped = lines.map((l) => (l.trim() === "" ? "" : l.slice(minIndent).replace(/\s+$/, "")));
  if (style === "|") return stripped.join("\n").trim();
  return stripped.map((l) => l.trim()).filter(Boolean).join(" ").trim();
}

function parseFrontmatter(text) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!m) return {};
  const lines = m[1].split(/\r?\n/);
  const data = {};
  const meta = {};
  let inMeta = false;

  const collectIndented = (start, parentIndent) => {
    let j = start;
    const buf = [];
    while (j < lines.length) {
      const l = lines[j];
      if (l.trim() !== "" && l.match(/^ */)[0].length <= parentIndent) break;
      buf.push(l);
      j++;
    }
    return { buf, next: j };
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = raw.match(/^ */)[0].length;
    const idx = trimmed.indexOf(":");
    if (idx <= 0) continue;
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();

    if (indent === 0) {
      if (key === "metadata" && !val) {
        inMeta = true;
        data.metadata = meta;
        continue;
      }
      inMeta = false;
      if (/^[>|][+-]?$/.test(val)) {
        const { buf, next } = collectIndented(i + 1, 0);
        data[key] = foldBlock(buf, val[0]);
        i = next - 1;
      } else if (val !== "") {
        data[key] = unwrap(val);
      }
      continue;
    }

    if (!inMeta || indent !== 2) continue;
    if (/^[>|][+-]?$/.test(val)) {
      const { buf, next } = collectIndented(i + 1, 2);
      meta[key] = foldBlock(buf, val[0]);
      i = next - 1;
      continue;
    }
    if (val !== "") {
      meta[key] = unwrap(val);
      continue;
    }
    // Empty value: YAML list of scalars (mitre_attack, tags) or a nested map (ignore the map).
    const { buf, next } = collectIndented(i + 1, 2);
    const items = buf
      .map((l) => l.trim())
      .filter((l) => l.startsWith("- "))
      .map((l) => unwrap(l.slice(2)));
    if (items.length) meta[key] = items.join(", ");
    i = next - 1;
  }
  return data;
}

function firstHeading(text, fallback) {
  const m = text.match(/^#\s+(.+)$/m);
  return m ? m[1].trim().slice(0, 120) : fallback;
}

function walkFiles(dir, base = dir, out = []) {
  let entries = [];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, base, out);
    else if (e.isFile()) out.push(path.relative(base, full).split(path.sep).join("/"));
  }
  return out;
}

function buildIndex() {
  const out = [];
  for (const group of ["standard", "plugins", "shared"]) {
    const groupDir = path.join(SKILLS_ROOT, group);
    for (const rel of walkFiles(groupDir)) {
      if (path.posix.basename(rel) !== "SKILL.md") continue;
      const full = path.join(groupDir, ...rel.split("/"));
      let text = "";
      try {
        text = fs.readFileSync(full, "utf8");
      } catch {
        continue;
      }
      const fm = parseFrontmatter(text);
      const meta = fm.metadata && typeof fm.metadata === "object" ? fm.metadata : {};
      const dirRel = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
      const slug = group === "standard" ? (dirRel || "decepticon") : `${group}/${dirRel || "root"}`;
      const segments = slug.split("/");
      const domain = group === "standard" ? segments[0] : segments[1] || group;
      const dirAbs = path.dirname(full);
      const files = walkFiles(dirAbs).filter((f) => f !== "SKILL.md");
      const name = fm.name || segments[segments.length - 1] || slug;
      const description = fm.description || "";
      const whenToUse = meta.when_to_use || "";
      const entry = {
        slug,
        group,
        domain,
        name,
        title: firstHeading(text, name),
        description,
        whenToUse,
        subdomain: meta.subdomain || "",
        mitre: meta.mitre_attack || "",
        tags: meta.tags || "",
        dir: dirAbs,
        files,
        bytes: Buffer.byteLength(text),
        hay: `${slug} ${name} ${description} ${whenToUse} ${meta.subdomain || ""} ${meta.mitre_attack || ""} ${meta.tags || ""}`.toLowerCase(),
        hayC: "",
      };
      entry.hayC = entry.hay.replace(/[^a-z0-9]/g, "");
      out.push(entry);
    }
  }
  const seen = new Set();
  const deduped = [];
  for (const e of out) {
    if (seen.has(e.slug)) continue;
    seen.add(e.slug);
    deduped.push(e);
  }
  deduped.sort((a, b) => a.slug.localeCompare(b.slug));
  return deduped;
}

const SKILLS = buildIndex();
const BY_SLUG = new Map(SKILLS.map((s) => [s.slug.toLowerCase(), s]));
const BY_NAME = new Map();
for (const s of SKILLS) {
  const key = s.name.toLowerCase();
  if (!BY_NAME.has(key)) BY_NAME.set(key, []);
  BY_NAME.get(key).push(s);
}

function termHit(hay, term) {
  if (hay.includes(term)) return true;
  if (term.length < 3) return false;
  const compact = term.replace(/[^a-z0-9]/g, "");
  return compact.length >= 3 && hay.replace(/[^a-z0-9]/g, "").includes(compact);
}

function scoreSkill(skill, terms) {
  const name = skill.name.toLowerCase();
  const slug = skill.slug.toLowerCase();
  const when = skill.whenToUse.toLowerCase();
  const desc = skill.description.toLowerCase();
  let score = 0;
  for (const t of terms) {
    if (name === t || slug === t) score += 8;
    else if (name.includes(t) || slug.includes(t)) score += 4;
    if (termHit(when, t)) score += 2;
    if (termHit(desc, t)) score += 1;
    if (termHit(skill.tags.toLowerCase(), t)) score += 1;
    if (termHit(skill.mitre.toLowerCase(), t)) score += 1;
  }
  return score;
}

function briefEntry(s) {
  return {
    slug: s.slug,
    name: s.name,
    domain: s.domain,
    description: s.description.length > 320 ? s.description.slice(0, 317) + "..." : s.description,
    when_to_use: s.whenToUse.length > 240 ? s.whenToUse.slice(0, 237) + "..." : s.whenToUse,
    files: s.files.length,
  };
}

export function skillCount() {
  return SKILLS.length;
}

export function skillDomains() {
  const counts = new Map();
  for (const s of SKILLS) {
    const key = s.group === "standard" ? s.domain : `${s.group}/${s.domain}`;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([domain, count]) => ({ domain, count }));
}

export function skillCatalog() {
  return {
    count: SKILLS.length,
    domains: skillDomains(),
    skills: SKILLS.map((s) => ({
      slug: s.slug,
      name: s.name,
      title: s.title,
      group: s.group,
      domain: s.domain,
      description: s.description,
      when_to_use: s.whenToUse,
      subdomain: s.subdomain,
      mitre_attack: s.mitre,
      files: s.files,
      bytes: s.bytes,
    })),
  };
}

export function skillIndex() {
  const domains = skillDomains();
  const main = domains.filter((d) => !d.domain.includes("/"));
  const extra = domains.filter((d) => d.domain.includes("/"));
  const fmt = (list) => list.map((d) => `${d.domain} (${d.count})`).join(", ");
  const lines = [fmt(main)];
  if (extra.length) lines.push(`plugins/shared: ${fmt(extra)}`);
  return lines.join("\n");
}

export function skillSearch({ query = "", domain = "", group = "", limit = 12 } = {}) {
  const max = Math.max(1, Math.min(40, Math.round(Number(limit) || 12)));
  const dom = String(domain || "").trim().toLowerCase();
  const grp = String(group || "").trim().toLowerCase();
  let pool = SKILLS;
  if (grp) pool = pool.filter((s) => s.group === grp);
  if (dom) {
    pool = pool.filter((s) => s.domain.toLowerCase() === dom || `${s.group}/${s.domain}`.toLowerCase() === dom || s.slug.toLowerCase().startsWith(dom + "/"));
  }
  const q = String(query || "").trim().toLowerCase();
  if (!q) {
    return {
      total_skills: SKILLS.length,
      matched: pool.length,
      domains: skillDomains(),
      skills: pool.slice(0, max).map(briefEntry),
      truncated: pool.length > max,
    };
  }
  const terms = q.split(/[^a-z0-9_.+#/-]+/i).filter((t) => t.length > 1);
  const all = terms.length ? pool.filter((s) => terms.every((t) => termHit(s.hay, t))) : [];
  const any = terms.length ? pool.filter((s) => terms.some((t) => termHit(s.hay, t))) : [];
  const ranked = (all.length ? all : any)
    .map((s) => ({ s, score: scoreSkill(s, terms) }))
    .sort((a, b) => b.score - a.score || a.s.slug.localeCompare(b.s.slug))
    .map((x) => x.s);
  const top = ranked.slice(0, max);
  return {
    total_skills: SKILLS.length,
    matched: ranked.length,
    exact_all_terms: all.length,
    domains: skillDomains(),
    skills: top.map((s) => ({ ...briefEntry(s), title: s.title, subdomain: s.subdomain, mitre_attack: s.mitre })),
    truncated: ranked.length > top.length,
    next: ranked.length > top.length ? "Narrow the query or pass domain / a higher limit (max 40)." : undefined,
  };
}

export function resolveSkill(ref) {
  const key = String(ref || "").trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "").replace(/^standard\//i, "").toLowerCase();
  if (!key) throw new Error("skill is required (slug or name from skill_search)");
  const exact = BY_SLUG.get(key);
  if (exact) return exact;
  const named = BY_NAME.get(key);
  if (named && named.length === 1) return named[0];
  if (named && named.length > 1) {
    const std = named.find((s) => s.group === "standard");
    if (std) return std;
  }
  const suffix = SKILLS.filter((s) => s.slug.toLowerCase().endsWith("/" + key));
  if (suffix.length === 1) return suffix[0];
  if (suffix.length > 1) {
    const std = suffix.filter((s) => s.group === "standard");
    const pick = std.length ? std : suffix;
    if (pick.length === 1) return pick[0];
    throw new Error(`"${ref}" matches several skills: ${pick.slice(0, 8).map((s) => s.slug).join(", ")} — pass the full slug`);
  }
  const loose = SKILLS.filter((s) => s.slug.toLowerCase().includes(key) || s.name.toLowerCase().includes(key));
  if (loose.length === 1) return loose[0];
  if (loose.length > 1) {
    throw new Error(`"${ref}" is ambiguous; candidates: ${loose.slice(0, 10).map((s) => s.slug).join(", ")} — pass the full slug`);
  }
  throw new Error(`no skill matches "${ref}" — call skill_search first`);
}

export function loadSkill(ref, file = "") {
  const s = resolveSkill(ref);
  let relFile = String(file || "").trim().replace(/\\/g, "/").replace(/^\/+/, "");
  if (!relFile) relFile = "SKILL.md";
  if (relFile.split("/").some((seg) => seg === ".." || seg === "." || seg === "")) {
    throw new Error("file must be a relative path inside the skill folder (e.g. references/attack-paths.md)");
  }
  const base = path.resolve(s.dir);
  const target = path.resolve(base, ...relFile.split("/"));
  if (target !== base && !target.startsWith(base + path.sep)) {
    throw new Error("file must stay inside the skill folder");
  }
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
    const available = ["SKILL.md", ...s.files].slice(0, 40).join(", ");
    throw new Error(`skill "${s.slug}" has no file "${relFile}" — available: ${available}`);
  }
  let content = fs.readFileSync(target, "utf8");
  const bytes = Buffer.byteLength(content);
  let truncated = false;
  if (content.length > MAX_SKILL_CHARS) {
    content = content.slice(0, MAX_SKILL_CHARS);
    truncated = true;
  }
  return {
    slug: s.slug,
    name: s.name,
    domain: s.domain,
    group: s.group,
    description: s.description,
    path: relFile,
    bytes,
    truncated,
    files: ["SKILL.md", ...s.files].slice(0, 60),
    note: SKILL_ADAPT_NOTE,
    content,
  };
}

export function skillFileCount() {
  return SKILLS.reduce((n, s) => n + 1 + s.files.length, 0);
}
