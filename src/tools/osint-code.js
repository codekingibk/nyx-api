import { defineTool } from "../registry.js";
import { fetchJson } from "../lib/http.js";
import { errMessage, toInt, truncate } from "../lib/util.js";

/* ------------------------------- grep.app ---------------------------------- */

async function grepApp(query, page, signal) {
  const r = await fetchJson(`https://grep.app/api/search?q=${encodeURIComponent(query)}&page=${page}`, {
    timeoutMs: 20000,
    headers: { Accept: "application/json", "User-Agent": "Mozilla/5.0 (compatible; nyx-agent/2.0)" },
    signal,
  });
  if (!r.ok) throw new Error(`grep.app returned HTTP ${r.status}${r.status === 429 ? " (Vercel bot challenge)" : ""}`);
  const d = r.data || {};
  const hits = d.hits?.hits || [];
  const total = d.hits?.total;
  return {
    total,
    results: hits.map((h) => ({
      repo: h.repo?.raw || h.repo,
      path: h.path?.raw || h.path,
      branch: h.branch?.raw || h.branch,
      content: truncate(String(h.content?.snippet || "").replace(/<[^>]+>/g, "").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"), 700),
    })),
  };
}

/* --------------------------- Sourcegraph streaming ------------------------ */

async function sourcegraph(query, limit, useRegex, timeoutMs, signal) {
  let q = query.trim();
  if (!/count:/i.test(q)) q += ` count:${limit}`;
  if (!/context:/i.test(q)) q = `context:global ${q}`;
  const t = useRegex ? "regexp" : "keyword";
  const url = `https://sourcegraph.com/.api/search/stream?q=${encodeURIComponent(q)}&v=V3&t=${t}`;
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  if (signal) {
    if (signal.aborted) ctrl.abort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  let stopReason = null;
  const timer = setTimeout(() => { stopReason = "time"; ctrl.abort(); }, timeoutMs);
  const results = [];
  let matchCount = null;
  let elapsed = null;
  try {
    let res;
    try {
      res = await fetch(url, { headers: { Accept: "text/event-stream", "User-Agent": "nyx-agent/2.0" }, signal: ctrl.signal });
    } catch (e) {
      if (stopReason === "time") throw new Error(`sourcegraph stream timed out after ${timeoutMs}ms`);
      throw new Error(`sourcegraph request failed: ${errMessage(e?.cause || e)}`);
    }
    if (!res.ok || !res.body) {
      const body = await res.text().catch(() => "");
      throw new Error(`sourcegraph returned HTTP ${res.status}: ${truncate(body, 200)}`);
    }
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    let event = null;
    let dataLines = [];
    const handle = () => {
      if (!dataLines.length) return false;
      const payload = dataLines.join("\n").trim();
      dataLines = [];
      const ev = event;
      event = null;
      if (!payload) return false;
      let data;
      try { data = JSON.parse(payload); } catch { return false; }
      if (ev === "matches" && Array.isArray(data)) {
        for (const m of data) {
          if (results.length >= limit) break;
          if (!m || (m.type !== "content" && m.type !== "path")) continue;
          const repo = String(m.repository || "").replace(/^github\.com\//, "");
          const path = m.path || "";
          const lines = (m.lineMatches || []).slice(0, 6).map((l) => `${(l.lineNumber ?? 0) + 1}: ${String(l.line || "").trim()}`).join("\n");
          const lineParam = m.lineMatches?.[0] ? `#L${m.lineMatches[0].lineNumber + 1}` : "";
          results.push({
            repo: String(m.repository || repo),
            path,
            language: m.language || undefined,
            stars: m.repoStars ?? undefined,
            url: `https://sourcegraph.com/${m.repository}/-/blob/${path}${lineParam}`,
            snippet: truncate(m.chunkMatches ? (m.chunkMatches[0]?.content || "") : lines, 600),
          });
        }
      } else if (ev === "progress" && data && data.done) {
        if (typeof data.matchCount === "number") matchCount = data.matchCount;
        if (typeof data.durationMs === "number") elapsed = data.durationMs;
      } else if (ev === "done") {
        stopReason = stopReason || "done";
        return true;
      }
      return false;
    };
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          if (line === "") { if (handle()) break; continue; }
          if (line.startsWith(":")) continue;
          if (line.startsWith("event:")) event = line.slice(6).trim();
          else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
        }
        if (results.length >= limit || stopReason === "done") { stopReason = stopReason || "limit"; break; }
      }
    } catch (e) {
      if (stopReason !== "time" && !signal?.aborted) throw e;
    } finally {
      try { ctrl.abort(); } catch { /* noop */ }
    }
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
  return {
    results,
    match_count: matchCount,
    partial: stopReason === "time" || stopReason === "limit" ? true : undefined,
    stop_reason: stopReason === "time" ? `stream stopped after ${timeoutMs}ms — partial results` : stopReason === "limit" ? "enough results collected, stream cancelled early" : undefined,
    duration_ms: elapsed ?? undefined,
    note: "Sourcegraph public code search across GitHub/GitLab/Bitbucket repos. Query supports Sourcegraph filters: lang:Python repo:^github\\.com/org/ file:\\.env$ content:\"password\".",
  };
}

/* ----------------------------- GitHub repositories ----------------------- */

async function githubRepos(query, limit, signal) {
  const r = await fetchJson(`https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&per_page=${Math.min(limit, 20)}&sort=stars`, {
    timeoutMs: 20000,
    headers: { Accept: "application/vnd.github+json", "User-Agent": "nyx-agent/2.0", "X-GitHub-Api-Version": "2022-11-28" },
    signal,
  });
  if (!r.ok) throw new Error(`GitHub repository search returned HTTP ${r.status}`);
  const d = r.data || {};
  return {
    total: d.total_count,
    results: (d.items || []).map((x) => ({
      repo: x.full_name,
      url: x.html_url,
      description: x.description ? truncate(x.description, 220) : undefined,
      stars: x.stargazers_count,
      forks: x.forks_count,
      language: x.language || undefined,
      updated_at: x.updated_at,
      topics: (x.topics || []).slice(0, 6),
    })),
  };
}

/* ---------------------------------- tool ---------------------------------- */

defineTool({
  id: "code_search",
  label: "Public code search",
  group: "intel",
  brief: "Search public source code via Sourcegraph, grep.app and GitHub for leaked credentials, keys, internal domains, API endpoints and usage examples.",
  description:
    "Search public source code repositories for secrets, leaked credentials, internal domains, API endpoints, configuration files and usage examples. Providers: sourcegraph (default; public Sourcegraph streaming search across GitHub/GitLab/Bitbucket with repo, path, line numbers and snippets — supports filters like lang:Python repo:^github\\.com/org/ file:\\.env$ content:\"password\" and regex via regex=true), grep.app (literal/regex search across GitHub repos; may be blocked by a bot challenge), github (GitHub repository search sorted by stars — repo metadata only), all (queries every provider in parallel). Combine results with secret_scan to triage real keys vs examples. Use for OSINT on a domain (e.g. '\"example.com\" password'), finding leaked API keys, config files, or discovering how an API is used.",
  parameters: {
    type: "object",
    properties: {
      provider: { type: "string", enum: ["sourcegraph", "grep.app", "github", "all"], description: "Which provider to query (default sourcegraph)" },
      query: { type: "string", description: "Search query (supports sourcegraph filters and quoted phrases)" },
      limit: { type: "integer", description: "Max results (default 10, max 30)" },
      page: { type: "integer", description: "Result page for grep.app (default 1)" },
      regex: { type: "boolean", description: "Enable regular-expression search (sourcegraph: regexp mode, grep.app: regexp=true)" },
    },
    required: ["query"],
  },
  timeoutMs: 45000,
  async execute(args, ctx) {
    const signal = ctx?.signal;
    const query = String(args.query || "").trim();
    if (!query) throw new Error("query is required");
    const provider = String(args.provider || "sourcegraph").toLowerCase();
    if (!["sourcegraph", "grep.app", "github", "all"].includes(provider)) {
      throw new Error(`unknown provider "${args.provider}" — use sourcegraph, grep.app, github or all`);
    }
    const limit = toInt(args.limit, 10, 1, 30);
    const page = toInt(args.page, 1, 1, 20);
    const out = { query, provider, limit };
    const tasks = [];
    if (provider === "sourcegraph" || provider === "all") {
      tasks.push(sourcegraph(query, limit, args.regex === true, 20000, signal)
        .then((r) => { out.sourcegraph = r; })
        .catch((e) => { out.sourcegraph = { error: errMessage(e) }; }));
    }
    if (provider === "grep.app" || provider === "all") {
      const q = args.regex === true ? `${query}&regexp=true` : query;
      tasks.push(grepApp(q, page, signal)
        .then((r) => { out.grep_app = r; })
        .catch((e) => { out.grep_app = { error: errMessage(e) }; }));
    }
    if (provider === "github" || provider === "all") {
      tasks.push(githubRepos(query, limit, signal)
        .then((r) => { out.github_repos = r; })
        .catch((e) => { out.github_repos = { error: errMessage(e) }; }));
    }
    await Promise.all(tasks);
    return out;
  },
});
