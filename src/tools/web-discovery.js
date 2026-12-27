import crypto from "node:crypto";
import zlib from "node:zlib";
import { defineTool } from "../registry.js";
import { headerValue, httpRequest } from "../lib/http.js";
import { DIRS, PARAMS, SUBDOMAINS, SENSITIVE_PATHS } from "../lib/wordlists.js";
import { buildCtx, ctxBaseline, ctxRequest, fingerprint, listFrom, previewBody, responseDiff, similarity } from "../lib/web.js";
import { cleanDomain, cleanHost, errMessage, normalizeUrl, runPool, toInt, truncate, unique } from "../lib/util.js";

function parseStatusSpec(spec, fallback = null) {
  if (!spec) return fallback;
  const set = new Set();
  for (const part of String(spec).split(/[,\s]+/).filter(Boolean)) {
    const m = part.match(/^(\d{3})-(\d{3})$/);
    if (m) for (let i = Number(m[1]); i <= Number(m[2]); i++) set.add(i);
    else if (/^\d{3}$/.test(part)) set.add(Number(part));
  }
  return set.size ? set : fallback;
}

function joinBase(baseUrl, dir) {
  const base = normalizeUrl(baseUrl);
  let basePath = base.pathname || "/";
  if (!basePath.endsWith("/")) basePath += "/";
  const rel = String(dir).replace(/^\/+/, "");
  return `${base.origin}${basePath}${rel}`;
}

function randPath(prefix = "nyx") {
  return `/${prefix}-${crypto.randomBytes(6).toString("hex")}`;
}

/* -------------------------------- dir_bust ------------------------------- */

defineTool({
  id: "dir_bust",
  label: "Directory brute-force",
  group: "web",
  brief: "Content discovery with a 480+ path wordlist, optional extensions, concurrency and soft-404 filtering.",
  description:
    "Brute-force directories and files on a web server using a built-in ~480-entry wordlist (custom wordlist supported) plus optional extensions (php, html, bak, zip...). Filters results by status codes, detects soft-404s by comparing against a random nonexistent path, and returns status, size, title and redirect location per hit.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Base URL, e.g. https://example.com/ or https://example.com/app/" },
      wordlist: { type: "string", description: "Optional custom paths (comma or newline separated)" },
      extensions: { type: "string", description: "Optional extensions to append, e.g. 'php,html,bak,zip'" },
      status_filter: { type: "string", description: "Status codes/ranges to report (default 200-399,401,403,405,500)" },
      concurrency: { type: "integer", description: "Parallel requests (default 25, max 60)" },
      max_words: { type: "integer", description: "Max base words to test (default 500, max 1500)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 25000)" },
      follow_redirects: { type: "boolean", description: "Follow redirects (default false)" },
      headers: { type: "object", description: "Optional request headers" },
    },
    required: ["url"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const base = normalizeUrl(args.url);
    const custom = typeof args.wordlist === "string" && args.wordlist.trim()
      ? args.wordlist.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean)
      : [];
    const words = unique([...custom, ...DIRS]).slice(0, toInt(args.max_words, 500, 1, 1500));
    const exts = listFrom(args.extensions).map((e) => e.replace(/^\./, ""));
    const paths = [];
    for (const w of words) {
      paths.push(w);
      for (const ext of exts.slice(0, 6)) {
        if (!/\.[a-z0-9]{2,5}$/i.test(w)) paths.push(`${w}.${ext}`);
      }
    }
    const allowed = parseStatusSpec(args.status_filter, parseStatusSpec("200-399,401,403,405,500"));
    const concurrency = toInt(args.concurrency, 25, 1, 60);
    const timeoutMs = toInt(args.timeout_ms, 8000, 1000, 25000);
    const headers = args.headers && typeof args.headers === "object" ? args.headers : {};
    const follow = args.follow_redirects === true;
    const started = Date.now();
    const soft = new Set();
    const softRes = await Promise.all(
      [1, 2].map(() => httpRequest(joinBase(base.href, randPath()), { headers, followRedirects: follow, timeoutMs, maxBytes: 120000 }).catch(() => null))
    );
    for (const r of softRes) if (r) soft.add(`${r.status}:${r.bytes}:${previewBody(r, 120)}`);
    const results = await runPool(paths, concurrency, async (p) => {
      const url = joinBase(base.href, p);
      try {
        const res = await httpRequest(url, { headers, followRedirects: follow, timeoutMs, maxBytes: 250000 });
        if (!allowed.has(res.status)) return null;
        if (soft.has(`${res.status}:${res.bytes}:${previewBody(res, 120)}`)) return null;
        if (res.status === 200 && /<title>\s*(404|not found)/i.test(res.body)) return null;
        return {
          path: "/" + String(p).replace(/^\/+/, ""),
          url: res.finalUrl,
          status: res.status,
          bytes: res.bytes,
          title: res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 120) || undefined,
          location: headerValue(res.headers, "location"),
          content_type: headerValue(res.headers, "content-type"),
          elapsed_ms: res.totalMs,
        };
      } catch (e) {
        return null;
      }
    });
    const hits = results.filter((r) => r.ok && r.value).map((r) => r.value);
    hits.sort((a, b) => a.path.localeCompare(b.path));
    return {
      base: base.href,
      tested: paths.length,
      found: hits.length,
      soft_404_baseline: Array.from(soft),
      results: hits,
      duration_ms: Date.now() - started,
    };
  },
});

/* ------------------------------ vhost_discover --------------------------- */

defineTool({
  id: "vhost_discover",
  label: "Virtual host discovery",
  group: "web",
  brief: "Find hidden virtual hosts by sending Host headers from a subdomain wordlist and comparing responses.",
  description:
    "Virtual-host brute-forcing: sends requests to a target IP/URL with different Host header values (built-in 380-entry subdomain wordlist + custom labels, optional base domain) and compares status, size, body hash and similarity against the default-host baseline. Reports Host values that produce distinct responses, optionally also probing HTTPS.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "Target URL or host, e.g. http://10.0.0.5/ or https://10.0.0.5/" },
      domain: { type: "string", description: "Base domain to append labels to (default: target hostname without www)" },
      wordlist: { type: "string", description: "Optional custom labels" },
      use_https: { type: "boolean", description: "Probe HTTPS instead of HTTP when target has no scheme (default false)" },
      concurrency: { type: "integer", description: "Parallel requests (default 20, max 50)" },
      max_words: { type: "integer", description: "Max labels (default 250, max 600)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 25000)" },
    },
    required: ["target"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const raw = String(args.target || "").trim();
    const target = /^https?:\/\//i.test(raw) ? raw : `${args.use_https === true ? "https" : "http"}://${raw}`;
    const base = normalizeUrl(target);
    const targetHost = base.hostname;
    const custom = typeof args.wordlist === "string" && args.wordlist.trim() ? args.wordlist.split(/[\s,]+/).filter(Boolean) : [];
    const domain = cleanDomain(args.domain || targetHost.replace(/^www\./, ""));
    const words = unique(custom.map((w) => w.toLowerCase())).concat(SUBDOMAINS).slice(0, toInt(args.max_words, 250, 1, 600));
    const hosts = unique(words.map((w) => (w.includes(".") ? w : `${w}.${domain}`)));
    const concurrency = toInt(args.concurrency, 20, 1, 50);
    const timeoutMs = toInt(args.timeout_ms, 8000, 1000, 25000);
    const baseHeaders = { "User-Agent": "Mozilla/5.0 nyx-vhost" };
    const baselineRes = await httpRequest(base.href, { headers: { ...baseHeaders, Host: targetHost }, insecure: true, followRedirects: false, timeoutMs, maxBytes: 200000 });
    const baseline = fingerprint(baselineRes);
    const wildcardHosts = [`${crypto.randomBytes(5).toString("hex")}.${domain}`, `nyx-${crypto.randomBytes(4).toString("hex")}.invalid`];
    const wild = [];
    for (const h of wildcardHosts) {
      try {
        const r = await httpRequest(base.href, { headers: { ...baseHeaders, Host: h }, insecure: true, followRedirects: false, timeoutMs, maxBytes: 200000 });
        wild.push(r.body);
      } catch { /* noop */ }
    }
    const results = await runPool(hosts, concurrency, async (host) => {
      try {
        const res = await httpRequest(base.href, { headers: { ...baseHeaders, Host: host }, insecure: true, followRedirects: false, timeoutMs, maxBytes: 200000 });
        const fp = fingerprint(res);
        const simBase = similarity(baselineRes.body, res.body);
        const wildSim = wild.length ? Math.max(...wild.map((b) => similarity(b, res.body))) : 0;
        const wildcardSame = wild.some((b) => b === res.body);
        const distinct = !wildcardSame && (fp.hash !== baseline.hash || fp.status !== baseline.status) && simBase < 0.985 && wildSim < 0.985;
        if (!distinct) return null;
        return { host, status: fp.status, bytes: fp.bytes, title: fp.title, location: fp.location, similarity_to_default: simBase, elapsed_ms: fp.elapsed_ms };
      } catch (e) {
        return null;
      }
    });
    const hits = results.filter((r) => r.ok && r.value).map((r) => r.value);
    hits.sort((a, b) => a.host.localeCompare(b.host));
    return {
      target: base.href,
      default_host: targetHost,
      domain,
      tested: hosts.length,
      baseline: { status: baseline.status, bytes: baseline.bytes, title: baseline.title },
      found: hits.length,
      vhosts: hits,
    };
  },
});

/* ----------------------------- sensitive_files --------------------------- */

function evidenceFor(path, res) {
  const body = res.body || "";
  const lower = String(path).toLowerCase();
  if (lower.endsWith(".env") || lower.includes(".env.")) {
    const keys = [...body.matchAll(/^\s*([A-Z][A-Z0-9_]{2,40})\s*=/gm)].map((m) => m[1]);
    const interesting = keys.filter((k) => /KEY|SECRET|PASS|TOKEN|DATABASE|DB_|AWS|STRIPE|SMTP|MAIL|API/i.test(k));
    return { kind: "env_file", keys_found: keys.slice(0, 40), sensitive_keys: interesting.slice(0, 25), preview: truncate(body.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#")).slice(0, 6).join("\n"), 600) };
  }
  if (lower.includes(".git/head")) return { kind: "git_head", preview: truncate(body.trim(), 200) };
  if (lower.includes(".git/config")) return { kind: "git_config", preview: truncate(body, 800), has_remote: /\[remote /i.test(body), urls: [...body.matchAll(/url\s*=\s*(\S+)/g)].map((m) => m[1]) };
  if (lower.includes(".git/index")) return { kind: "git_index", bytes: res.bytes };
  if (lower.includes(".ssh/") || lower.includes("id_rsa")) return { kind: "ssh_key", private_key: /PRIVATE KEY/.test(body), preview: truncate(body.slice(0, 120), 120) };
  if (lower.endsWith(".sql") || lower.includes(".sql")) return { kind: "sql_dump", preview: truncate(body.slice(0, 400), 400), tables: unique([...body.matchAll(/CREATE TABLE [`"']?([A-Za-z0-9_]+)/gi)].map((m) => m[1])).slice(0, 20) };
  if (lower.includes("phpinfo")) return { kind: "phpinfo", preview: previewBody(res, 300) };
  if (lower.includes("actuator")) return { kind: "actuator", preview: truncate(body, 800) };
  if (lower.includes("swagger") || lower.includes("openapi") || lower.includes("api-docs")) return { kind: "api_spec", preview: truncate(body.slice(0, 300), 300) };
  return { kind: "content", preview: previewBody(res, 300) };
}

defineTool({
  id: "sensitive_files",
  label: "Sensitive file exposure",
  group: "web",
  brief: "Probe 100+ sensitive paths (.env, .git, backups, SQL dumps, keys, actuator, phpinfo) with evidence extraction.",
  description:
    "Check a web root for exposed secrets and sensitive files: .env variants, .git metadata, SVN/Hg, .htpasswd, SSH keys, AWS credentials, WordPress/PHP/Django config backups, SQL dumps, archives, phpinfo, Spring Boot actuator, server-status, Swagger specs, manifests and more. Filters soft-404s and extracts concrete evidence (env keys, git remotes, SQL table names).",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Base URL" },
      paths: { type: "string", description: "Optional custom comma/newline separated paths to check" },
      concurrency: { type: "integer", description: "Parallel requests (default 20, max 50)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 9000, max 25000)" },
      include_protected: { type: "boolean", description: "Also report 401/403 protected paths (default false)" },
    },
    required: ["url"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const base = normalizeUrl(args.url);
    const custom = typeof args.paths === "string" && args.paths.trim()
      ? args.paths.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean).map((p) => ({ path: p.startsWith("/") ? p : `/${p}`, label: "custom path", severity: "info" }))
      : [];
    const items = custom.length ? custom : SENSITIVE_PATHS;
    const concurrency = toInt(args.concurrency, 20, 1, 50);
    const timeoutMs = toInt(args.timeout_ms, 9000, 1000, 25000);
    const soft = new Set();
    for (let i = 0; i < 2; i++) {
      try {
        const r = await httpRequest(joinBase(base.href, randPath()), { timeoutMs, maxBytes: 150000, followRedirects: false });
        soft.add(`${r.status}:${r.bytes}:${previewBody(r, 120)}`);
      } catch { /* noop */ }
    }
    const results = await runPool(items, concurrency, async (item) => {
      const url = joinBase(base.href, item.path);
      try {
        const res = await httpRequest(url, { timeoutMs, maxBytes: 300000, followRedirects: false });
        if (res.status === 200 || res.status === 206) {
          if (soft.has(`${res.status}:${res.bytes}:${previewBody(res, 120)}`)) return null;
          if (/^<!doctype html>[\s\S]*<title>\s*404/i.test(res.body)) return null;
          const ev = evidenceFor(item.path, res);
          return { path: item.path, label: item.label, severity: item.severity, url: res.finalUrl, status: res.status, bytes: res.bytes, content_type: headerValue(res.headers, "content-type"), evidence: ev };
        }
        if (args.include_protected === true && (res.status === 401 || res.status === 403)) {
          return { path: item.path, label: item.label, severity: "info", url: res.finalUrl, status: res.status, bytes: res.bytes, protected: true, content_type: headerValue(res.headers, "content-type") };
        }
        return null;
      } catch (e) {
        return null;
      }
    });
    const findings = results.filter((r) => r.ok && r.value).map((r) => r.value);
    findings.sort((a, b) => a.path.localeCompare(b.path));
    return {
      base: base.href,
      checked: items.length,
      exposed_count: findings.filter((f) => !f.protected).length,
      protected_count: findings.filter((f) => f.protected).length,
      findings,
    };
  },
});

/* --------------------------------- git_dump ------------------------------ */

function gitObjectUrl(gitBase, sha) {
  return new URL(`objects/${sha.slice(0, 2)}/${sha.slice(2)}`, gitBase).toString();
}

async function fetchGitObject(gitBase, sha, timeoutMs, cache) {
  if (cache.has(sha)) return cache.get(sha);
  const res = await httpRequest(gitObjectUrl(gitBase, sha), { timeoutMs, maxBytes: 4_000_000, followRedirects: false });
  if (res.status !== 200 || !res.bytes) throw new Error(`object ${sha} returned HTTP ${res.status}`);
  let raw;
  try {
    raw = zlib.inflateSync(res.bodyBuffer);
  } catch {
    throw new Error(`object ${sha} is not a zlib loose object (packed objects are not supported)`);
  }
  const nul = raw.indexOf(0);
  if (nul < 0) throw new Error(`object ${sha} has invalid git header`);
  const header = raw.subarray(0, nul).toString("utf8");
  const type = header.split(" ")[0];
  const obj = { type, body: raw.subarray(nul + 1), size: raw.length - nul - 1 };
  cache.set(sha, obj);
  return obj;
}

function parseCommit(buf) {
  const text = buf.toString("utf8");
  const sep = text.indexOf("\n\n");
  const meta = sep >= 0 ? text.slice(0, sep) : text;
  const message = sep >= 0 ? text.slice(sep + 2) : "";
  return {
    tree: meta.match(/^tree ([0-9a-f]{40})/m)?.[1],
    parents: [...meta.matchAll(/^parent ([0-9a-f]{40})/gm)].map((m) => m[1]),
    author: meta.match(/^author (.+)$/m)?.[1],
    committer: meta.match(/^committer (.+)$/m)?.[1],
    message: truncate(message.trim(), 500),
  };
}

function parseTree(buf) {
  const entries = [];
  let i = 0;
  while (i < buf.length) {
    const sp = buf.indexOf(0x20, i);
    if (sp < 0) break;
    const mode = buf.subarray(i, sp).toString("utf8");
    const z = buf.indexOf(0, sp + 1);
    if (z < 0 || z + 21 > buf.length) break;
    const name = buf.subarray(sp + 1, z).toString("utf8");
    const sha = buf.subarray(z + 1, z + 21).toString("hex");
    entries.push({ mode, name, sha });
    i = z + 21;
  }
  return entries;
}

function interestingScore(path) {
  const p = path.toLowerCase();
  const base = p.split("/").pop() || "";
  let s = 0;
  if (/^\.env|\.env\.|wp-config|config|settings|credentials|secret|\.pem$|id_rsa|\.key$|\.p12$|\.pfx$/.test(base)) s += 100;
  if (/\.sql$|\.sql\.gz$|\.bak$|\.backup$|\.old$|dump|backup/.test(base)) s += 80;
  if (/\.ya?ml$|\.json$|\.ini$|\.conf$|\.cfg$|\.toml$|\.xml$|\.properties$/.test(base)) s += 45;
  if (/\.php$|\.py$|\.js$|\.ts$|\.rb$|\.go$|\.java$|\.sh$/.test(base)) s += 25;
  if (/^(dockerfile|docker-compose|\.npmrc|\.htpasswd|\.gitignore|readme)/.test(base)) s += 20;
  return s;
}

defineTool({
  id: "git_dump",
  label: "Exposed .git dump",
  group: "web",
  brief: "Reconstruct source code from an exposed .git directory by reading HEAD, refs, commits, trees and loose objects.",
  description:
    "Exploit an exposed /.git/ directory: read HEAD, resolve the branch or packed-refs to a commit, fetch and inflate loose git objects (commits, trees, blobs), walk commit history via parent links, enumerate the full file tree and download file contents prioritized for secrets/configs/source. Reports whether the repository is exposed and reconstructs files even without a .git/index.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Site URL or path to .git, e.g. https://example.com/ or https://example.com/.git/" },
      max_files: { type: "integer", description: "Max blobs to download (default 60, max 200)" },
      max_commits: { type: "integer", description: "Max commits to walk (default 20, max 100)" },
      timeout_ms: { type: "integer", description: "Per-object timeout ms (default 10000, max 25000)" },
    },
    required: ["url"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const u = normalizeUrl(args.url);
    const p = u.pathname.replace(/\/+$/, "");
    const gitBase = /\/\.git$/i.test(p) ? `${u.origin}${p}/` : `${u.origin}${p}/.git/`;
    const timeoutMs = toInt(args.timeout_ms, 10000, 2000, 25000);
    const maxFiles = toInt(args.max_files, 60, 1, 200);
    const maxCommits = toInt(args.max_commits, 20, 1, 100);
    const headRes = await httpRequest(new URL("HEAD", gitBase).toString(), { timeoutMs, maxBytes: 4000, followRedirects: false });
    if (headRes.status !== 200 || !/^(ref:|[0-9a-f]{40})/m.test(headRes.body.trim())) {
      throw new Error(`no exposed .git directory at ${gitBase} (HEAD returned HTTP ${headRes.status})`);
    }
    const headRaw = headRes.body.trim();
    const packedRefs = await httpRequest(new URL("packed-refs", gitBase).toString(), { timeoutMs, maxBytes: 500000, followRedirects: false }).catch(() => null);
    const refs = {};
    if (packedRefs?.status === 200) {
      for (const line of packedRefs.body.split(/\r?\n/)) {
        const m = line.match(/^([0-9a-f]{40})\s+(\S+)$/);
        if (m) refs[m[2]] = m[1];
      }
    }
    let headRef = null;
    let headSha = null;
    if (headRaw.startsWith("ref:")) {
      headRef = headRaw.replace(/^ref:\s*/, "").trim();
      const refRes = await httpRequest(new URL(headRef, gitBase).toString(), { timeoutMs, maxBytes: 200, followRedirects: false }).catch(() => null);
      if (refRes?.status === 200 && /^[0-9a-f]{40}/.test(refRes.body.trim())) headSha = refRes.body.trim().slice(0, 40);
      else if (refs[headRef]) headSha = refs[headRef];
    } else {
      headSha = headRaw.slice(0, 40);
    }
    if (!headSha) throw new Error(`.git/HEAD points to ${headRef} but the ref/object was not retrievable`);
    refs[headRef || "HEAD"] = headSha;
    const cache = new Map();
    const commits = [];
    const queue = [{ sha: headSha, depth: 0 }];
    const seenCommits = new Set();
    while (queue.length && commits.length < maxCommits) {
      const { sha, depth } = queue.shift();
      if (seenCommits.has(sha)) continue;
      seenCommits.add(sha);
      try {
        const obj = await fetchGitObject(gitBase, sha, timeoutMs, cache);
        if (obj.type !== "commit") continue;
        const c = parseCommit(obj.body);
        commits.push({ sha, ...c, parents: c.parents.length });
        if (depth < maxCommits) for (const parent of c.parents) if (!seenCommits.has(parent)) queue.push({ sha: parent, depth: depth + 1 });
      } catch (e) {
        commits.push({ sha, error: errMessage(e) });
      }
    }
    const treeCache = new Map();
    const files = [];
    const treeErrors = [];
    async function walkTree(sha, prefix, depth = 0) {
      if (depth > 20 || files.length > 3000) return;
      if (treeCache.has(sha)) return;
      treeCache.set(sha, true);
      let obj;
      try {
        obj = await fetchGitObject(gitBase, sha, timeoutMs, cache);
      } catch (e) {
        treeErrors.push({ sha, error: errMessage(e) });
        return;
      }
      if (obj.type !== "tree") return;
      for (const entry of parseTree(obj.body)) {
        const path = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.mode === "40000" || entry.mode === "040000") await walkTree(entry.sha, path, depth + 1);
        else if (entry.mode === "160000") files.push({ path, sha: entry.sha, mode: "submodule", size: 0, type: "submodule" });
        else files.push({ path, sha: entry.sha, mode: entry.mode, type: "blob", size: null });
      }
    }
    const rootTree = commits.find((c) => c.sha === headSha && c.tree)?.tree || commits.find((c) => c.tree)?.tree;
    if (rootTree) await walkTree(rootTree, "");
    const ordered = files.slice().sort((a, b) => interestingScore(b.path) - interestingScore(a.path) || a.path.localeCompare(b.path));
    let totalDownloaded = 0;
    let fetched = 0;
    let budgetExceeded = false;
    for (const file of ordered) {
      if (file.type !== "blob") continue;
      if (fetched >= maxFiles || totalDownloaded > 260000) { budgetExceeded = true; break; }
      try {
        const obj = await fetchGitObject(gitBase, file.sha, timeoutMs, cache);
        file.size = obj.size;
        if (obj.type === "blob") {
          const buf = obj.body;
          let binary = false;
          const sample = buf.subarray(0, 1024);
          let ctrl = 0;
          for (const b of sample) if (b === 0 || (b < 9 && b !== 0) || (b > 13 && b < 32)) ctrl++;
          if (ctrl > 20) binary = true;
          const remaining = 320000 - totalDownloaded;
          if (!binary) {
            const text = buf.toString("utf8");
            file.content = truncate(text, Math.min(12000, Math.max(1000, remaining)));
            file.content_truncated = text.length > file.content.length;
          } else {
            file.binary = true;
            file.content_base64 = buf.subarray(0, 3000).toString("base64");
            file.content_truncated = buf.length > 3000;
          }
          totalDownloaded += file.content?.length || 0;
          fetched++;
        }
      } catch (e) {
        file.error = errMessage(e);
      }
    }
    const exposed = files.length > 0 || commits.some((c) => c.tree);
    return {
      url: u.href,
      git_base: gitBase,
      exposed,
      head: headRaw,
      head_ref: headRef,
      head_sha: headSha,
      refs_found: Object.keys(refs).slice(0, 80),
      commits: commits.slice(0, maxCommits).map((c) => ({
        sha: c.sha,
        author: c.author,
        committer: c.committer,
        message: c.message,
        parent_count: c.parents,
        error: c.error,
      })),
      commit_count: commits.length,
      file_count: files.length,
      files_downloaded: fetched,
      files_truncated: budgetExceeded,
      sensitive_candidates: files.filter((f) => interestingScore(f.path) >= 45).map((f) => f.path).slice(0, 60),
      files: ordered.slice(0, Math.max(maxFiles, 80)).map((f) => ({
        path: f.path,
        sha: f.sha,
        size: f.size,
        mode: f.mode,
        binary: f.binary || undefined,
        content: f.content,
        content_base64: f.content_base64,
        content_truncated: f.content_truncated || undefined,
        error: f.error,
      })),
      tree_errors: treeErrors.slice(0, 10),
    };
  },
});

/* ------------------------------- http_fuzz ------------------------------- */

defineTool({
  id: "http_fuzz",
  label: "HTTP fuzzer",
  group: "web",
  brief: "Generic HTTP fuzzer: replace FUZZ in URL, headers or body with wordlist entries, filter by status/size/words.",
  description:
    "Generic web fuzzer. Put the FUZZ keyword in the URL path/query, header values and/or body; each wordlist entry (built-in directory wordlist or custom) is substituted everywhere and the request is sent. Supports concurrency, status-code matching, size/word filters, soft-404 suppression against a random baseline, and reports status, bytes, words, lines, timing and title per match.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "URL containing FUZZ, e.g. https://example.com/FUZZ or https://example.com/?q=FUZZ" },
      wordlist: { type: "string", description: "Custom payloads (comma/newline separated); default built-in ~480 wordlist" },
      data: { type: "string", description: "Optional body containing FUZZ" },
      headers: { type: "object", description: "Optional headers; values may contain FUZZ" },
      match_status: { type: "string", description: "Status codes/ranges to include (default 200-399,401,403,405,500)" },
      filter_size: { type: "string", description: "Exclude responses with these byte lengths (comma separated)" },
      filter_words: { type: "string", description: "Exclude responses with these word counts (comma separated)" },
      concurrency: { type: "integer", description: "Parallel requests (default 20, max 50)" },
      max_words: { type: "integer", description: "Max payloads (default 300, max 2000)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 25000)" },
      follow_redirects: { type: "boolean", description: "Follow redirects (default false)" },
    },
    required: ["url"],
  },
  timeoutMs: 180000,
  async execute(args) {
    if (!String(args.url || "").includes("FUZZ") && !String(args.data || "").includes("FUZZ") && !JSON.stringify(args.headers || {}).includes("FUZZ")) {
      throw new Error("place the FUZZ keyword in the url, data or a header value");
    }
    const baseUrl = normalizeUrl(String(args.url).replace(/FUZZ/g, "nyxbaseline")).toString();
    const custom = typeof args.wordlist === "string" && args.wordlist.trim() ? args.wordlist.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean) : [];
    const words = unique([...custom, ...DIRS]).slice(0, toInt(args.max_words, 300, 1, 2000));
    const allowed = parseStatusSpec(args.match_status, parseStatusSpec("200-399,401,403,405,500"));
    const filterSize = new Set(listFrom(args.filter_size).map(Number).filter(Number.isFinite));
    const filterWords = new Set(listFrom(args.filter_words).map(Number).filter(Number.isFinite));
    const concurrency = toInt(args.concurrency, 20, 1, 50);
    const timeoutMs = toInt(args.timeout_ms, 8000, 1000, 25000);
    const follow = args.follow_redirects === true;
    const baseHeaders = args.headers && typeof args.headers === "object" ? args.headers : {};
    const rawBaseData = args.data != null ? String(args.data) : null;
    const baselineUrl = String(args.url).replace(/FUZZ/g, "nyx" + crypto.randomBytes(4).toString("hex"));
    const baselineHeaders = Object.fromEntries(Object.entries(baseHeaders).map(([k, v]) => [k, String(v).replace(/FUZZ/g, "nyxbase")]));
    const baselineData = rawBaseData != null ? rawBaseData.replace(/FUZZ/g, "nyxbase") : null;
    let baseline = null;
    try {
      const br = await httpRequest(baselineUrl, { headers: baselineHeaders, body: baselineData, followRedirects: follow, timeoutMs, maxBytes: 250000 });
      baseline = { status: br.status, bytes: br.bytes, hash: crypto.createHash("sha1").update(br.body).digest("hex"), preview: previewBody(br, 200) };
    } catch { /* noop */ }
    const results = await runPool(words, concurrency, async (word) => {
      const url = String(args.url).split("FUZZ").join(word);
      const headers = Object.fromEntries(Object.entries(baseHeaders).map(([k, v]) => [k, String(v).split("FUZZ").join(word)]));
      const body = rawBaseData != null ? rawBaseData.split("FUZZ").join(word) : null;
      try {
        const res = await httpRequest(url, { headers, body, followRedirects: follow, timeoutMs, maxBytes: 300000 });
        if (!allowed.has(res.status)) return null;
        const text = res.body || "";
        const wordCount = text.split(/\s+/).filter(Boolean).length;
        const lineCount = text ? text.split(/\r?\n/).length : 0;
        if (filterSize.has(res.bytes) || filterWords.has(wordCount)) return null;
        if (baseline && res.status === baseline.status && res.bytes === baseline.bytes && previewBody(res, 200) === baseline.preview) return null;
        return {
          payload: word,
          url: res.finalUrl,
          status: res.status,
          bytes: res.bytes,
          words: wordCount,
          lines: lineCount,
          elapsed_ms: res.totalMs,
          title: text.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 100) || undefined,
          location: headerValue(res.headers, "location"),
        };
      } catch (e) {
        return null;
      }
    });
    const hits = results.filter((r) => r.ok && r.value).map((r) => r.value);
    return {
      template: args.url,
      baseline: baseline ? { status: baseline.status, bytes: baseline.bytes } : null,
      tested: words.length,
      matches: hits.length,
      results: hits,
    };
  },
});

/* --------------------------- parameter_discovery ------------------------- */

function extractPageIntel(html, baseUrl) {
  const forms = [];
  for (const m of String(html || "").matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1];
    const action = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] || "";
    const method = (attrs.match(/\bmethod\s*=\s*["']?([a-zA-Z]+)/i)?.[1] || "GET").toUpperCase();
    const inputs = [];
    for (const im of m[2].matchAll(/<(?:input|select|textarea|button)\b([^>]*)>/gi)) {
      const name = im[1].match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      const type = im[1].match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1] || im[0].match(/^<(\w+)/i)?.[1] || "text";
      if (name) inputs.push({ name, type: type.toLowerCase() });
    }
    let resolved = "";
    try { resolved = new URL(action || baseUrl, baseUrl).toString(); } catch { resolved = baseUrl; }
    forms.push({ action: resolved, method, inputs });
  }
  const params = new Set();
  const links = new Set();
  for (const m of String(html || "").matchAll(/<a\b[^>]*href\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1].replace(/&amp;/g, "&"), baseUrl);
      if (u.origin === new URL(baseUrl).origin) {
        links.add(u.origin + u.pathname);
        for (const k of u.searchParams.keys()) params.add(k);
      }
    } catch { /* noop */ }
  }
  for (const f of forms) for (const i of f.inputs) params.add(i.name);
  return { forms, links: Array.from(links).slice(0, 20), params: Array.from(params) };
}

defineTool({
  id: "parameter_discovery",
  label: "Parameter discovery",
  group: "web",
  brief: "Crawl forms/links/query strings, then discover hidden GET/POST parameters by response-diff probing.",
  description:
    "Discover parameters used by a web endpoint. First parses the page for forms, input names, internal links and query parameters. Then, unless bruteforce=false, sends probe requests adding each candidate parameter (built-in 300+ parameter wordlist or custom) with a unique marker value and compares status, size and body similarity against baseline to flag hidden parameters that change the response.",
  parameters: {
    type: "object",
    properties: {
      url: { type: "string", description: "Target URL (with or without query string)" },
      method: { type: "string", enum: ["GET", "POST"], description: "Method for hidden-param probing (default GET)" },
      data: { type: "string", description: "Optional form/JSON body template for POST probing (existing keys plus candidate params)" },
      params: { type: "string", description: "Optional custom candidate parameter names (comma separated)" },
      bruteforce: { type: "boolean", description: "Probe hidden parameters (default true)" },
      max_params: { type: "integer", description: "Max candidates to probe (default 160, max 400)" },
      concurrency: { type: "integer", description: "Parallel probes (default 12, max 30)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 20000)" },
    },
    required: ["url"],
  },
  timeoutMs: 180000,
  async execute(args) {
    const pageUrl = normalizeUrl(args.url).toString();
    const pageRes = await httpRequest(pageUrl, { timeoutMs: 15000, maxBytes: 600000 }).catch(() => null);
    const intel = extractPageIntel(pageRes?.body || "", pageUrl);
    const out = {
      url: pageUrl,
      crawled: { forms: intel.forms, form_fields: unique(intel.forms.flatMap((f) => f.inputs.map((i) => i.name))), links_found: intel.links.length, params_in_page: intel.params },
    };
    if (args.bruteforce === false) return out;
    const ctx = buildCtx({ ...args, method: args.method || "GET", data: args.data });
    if (!ctx.url) throw new Error("url is required");
    const custom = typeof args.params === "string" && args.params.trim() ? args.params.split(/[,\s]+/).filter(Boolean) : [];
    const candidates = unique([...custom, ...PARAMS]).filter((p) => !ctx.params.includes(p)).slice(0, toInt(args.max_params, 160, 1, 400));
    const marker = "nyx" + crypto.randomBytes(4).toString("hex");
    const baseline = await ctxBaseline(ctx, { timeoutMs: toInt(args.timeout_ms, 8000, 1000, 20000) });
    const timeoutMs = toInt(args.timeout_ms, 8000, 1000, 20000);
    const results = await runPool(candidates, toInt(args.concurrency, 12, 1, 30), async (name) => {
      try {
        const res = await ctxRequest(ctx, name, marker, { timeoutMs });
        const diff = responseDiff(baseline, res);
        const reflected = res.body.includes(marker);
        const interesting = reflected || !diff.same_status || (diff.body_changed && (diff.similarity < 0.96 || Math.abs(res.bytes - baseline.bytes) > Math.max(40, baseline.bytes * 0.04)));
        if (!interesting) return null;
        return {
          param: name,
          reflected,
          status: res.status,
          baseline_status: baseline.status,
          bytes: res.bytes,
          baseline_bytes: baseline.bytes,
          similarity: diff.similarity,
          location: headerValue(res.headers, "location"),
        };
      } catch (e) {
        return null;
      }
    });
    const hidden = results.filter((r) => r.ok && r.value).map((r) => r.value);
    return {
      ...out,
      baseline: { status: baseline.status, bytes: baseline.bytes },
      probed: candidates.length,
      hidden_count: hidden.length,
      hidden_params: hidden,
    };
  },
});
