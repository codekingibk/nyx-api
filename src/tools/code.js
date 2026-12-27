import { defineTool } from "../registry.js";
import { fetchJson } from "../lib/http.js";
import { errMessage, sleep, toInt, truncate } from "../lib/util.js";

const WANDBOX_API = "https://wandbox.org/api";
const PAIZA_API = "https://api.paiza.io/runners";

/**
 * Language table. `wandbox` is the language group in wandbox list.json, `pattern` picks the
 * newest non-head compiler in that group, `fallback` is used if list.json is unreachable.
 */
const LANGS = {
  python: { wandbox: "Python", pattern: /^cpython-3\.\d/, fallback: "cpython-3.14.10", paiza: "python3" },
  javascript: { wandbox: "JavaScript", pattern: /^nodejs-\d/, fallback: "nodejs-20.17.0", paiza: "javascript" },
  typescript: { wandbox: "TypeScript", pattern: /^typescript-\d/, fallback: "typescript-5.6.2", paiza: "typescript" },
  c: { wandbox: "C", pattern: /^gcc-\d.*-c$/, fallback: "gcc-13.2.0-c", paiza: "c" },
  cpp: { wandbox: "C++", pattern: /^gcc-\d/, fallback: "gcc-13.2.0", paiza: "cpp" },
  csharp: { wandbox: "C#", pattern: /^dotnetcore-\d/, fallback: "dotnetcore-8.0.402", paiza: "csharp" },
  java: { wandbox: "Java", pattern: /^openjdk-jdk-\d/, fallback: "openjdk-jdk-22+36", paiza: "java" },
  go: { wandbox: "Go", pattern: /^go-\d/, fallback: "go-1.27.4", paiza: "go" },
  rust: { wandbox: "Rust", pattern: /^rust-\d/, fallback: "rust-1.100.0", paiza: "rust" },
  ruby: { wandbox: "Ruby", pattern: /^ruby-\d/, fallback: "ruby-4.0.2", paiza: "ruby" },
  php: { wandbox: "PHP", pattern: /^php-8/, fallback: "php-8.3.12", paiza: "php" },
  bash: { wandbox: "Bash script", pattern: /^bash$/, fallback: "bash", paiza: "bash" },
  lua: { wandbox: "Lua", pattern: /^lua-5\.4/, fallback: "lua-5.4.7" },
  perl: { wandbox: "Perl", pattern: /^perl-5\.4/, fallback: "perl-5.44.0", paiza: "perl" },
  r: { wandbox: "R", pattern: /^r-\d/, fallback: "r-4.4.1", paiza: "r" },
  sqlite3: { wandbox: "SQL", pattern: /^sqlite-/, fallback: "sqlite-3.46.1" },
  swift: { wandbox: "Swift", pattern: /^swift-\d/, fallback: "swift-6.0.1", paiza: "swift" },
  scala: { wandbox: "Scala", pattern: /^scala-3/, fallback: "scala-3.5.1", paiza: "scala" },
  elixir: { wandbox: "Elixir", pattern: /^elixir-\d/, fallback: "elixir-1.17.3", paiza: "elixir" },
  haskell: { wandbox: "Haskell", pattern: /^ghc-\d/, fallback: "ghc-9.10.1", paiza: "haskell" },
  erlang: { wandbox: "Erlang", pattern: /^erlang-\d/, fallback: "erlang-27.1" },
  julia: { wandbox: "Julia", pattern: /^julia-\d/, fallback: "julia-1.10.5" },
  zig: { wandbox: "Zig", pattern: /^zig-\d/, fallback: "zig-0.13.0" },
  nim: { wandbox: "Nim", pattern: /^nim-2/, fallback: "nim-2.4.2" },
  crystal: { wandbox: "Crystal", pattern: /^crystal-\d/, fallback: "crystal-1.13.3" },
  ocaml: { wandbox: "OCaml", pattern: /^ocaml-\d/, fallback: "ocaml-5.2.0" },
  groovy: { wandbox: "Groovy", pattern: /^groovy-\d/, fallback: "groovy-4.0.23" },
  d: { wandbox: "D", pattern: /^dmd-\d/, fallback: "dmd-2.109.1" },
  pascal: { wandbox: "Pascal", pattern: /^fpc-\d/, fallback: "fpc-3.2.2" },
  lisp: { wandbox: "Lisp", pattern: /^sbcl-\d/, fallback: "sbcl-2.4.9" },
};

const ALIASES = {
  python3: "python", py: "python", python2: null,
  js: "javascript", node: "javascript", nodejs: "javascript",
  ts: "typescript", "c++": "cpp", cxx: "cpp", cc: "cpp",
  cs: "csharp", "c#": "csharp", golang: "go", rs: "rust", rb: "ruby",
  sh: "bash", shell: "bash", zsh: "bash", sql: "sqlite3", sqlite: "sqlite3",
  hs: "haskell", exs: "elixir",
};

let compilerCache = { at: 0, map: null, meta: null };

async function loadWandboxCompilers() {
  if (compilerCache.map && Date.now() - compilerCache.at < 10 * 60 * 1000) return compilerCache;
  try {
    const r = await fetchJson(`${WANDBOX_API}/list.json`, { timeoutMs: 15000 });
    if (r.ok && Array.isArray(r.data)) {
      const map = new Map();
      const meta = new Map();
      for (const c of r.data) {
        if (!c || !c.name || !c.language) continue;
        if (!map.has(c.language)) map.set(c.language, []);
        map.get(c.language).push(c.name);
        meta.set(c.name, { runtimeArgs: c["runtime-option-raw"] === true, version: c.version || "" });
      }
      compilerCache = { at: Date.now(), map, meta };
      return compilerCache;
    }
  } catch { /* offline or rate limited — fall back to pinned compiler names */ }
  return compilerCache;
}

function pickCompiler(cache, canonical) {
  const entry = LANGS[canonical];
  const names = cache.map?.get(entry.wandbox) || [];
  const found = names.find((n) => entry.pattern.test(n) && !/head/.test(n)) || names.find((n) => entry.pattern.test(n));
  return found || entry.fallback;
}

function resolveLanguage(raw) {
  let key = String(raw || "").trim().toLowerCase();
  if (ALIASES[key] === null) return null;
  if (ALIASES[key]) key = ALIASES[key];
  if (LANGS[key]) return key;
  for (const [k, v] of Object.entries(LANGS)) {
    if (v.wandbox.toLowerCase() === key) return k;
  }
  return null;
}

function prepareCode(canonical, code) {
  if (canonical === "java") {
    // Wandbox compiles prog.java: drop `public` from top-level class declarations so `public class Main` works.
    return code.replace(/\bpublic\s+(?=(?:final\s+|abstract\s+|strictfp\s+)*(?:class|interface|enum|record)\s+\w+)/g, "");
  }
  return code;
}

/* --------------------------------- Wandbox -------------------------------- */

async function wandboxRun(canonical, compiler, code, stdin, args, cache) {
  const body = { compiler, code, stdin: stdin ?? "" };
  const meta = cache.meta?.get(compiler);
  let argsNote;
  if (args.length) {
    if (meta && meta.runtimeArgs === false) argsNote = `compiler ${compiler} does not accept command-line arguments on Wandbox — args ignored`;
    else body["runtime-option-raw"] = args.join("\n");
  }
  const r = await fetchJson(`${WANDBOX_API}/compile.json`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body,
    timeoutMs: 55000,
  });
  if (!r.ok) throw new Error(`Wandbox HTTP ${r.status}: ${truncate(r.data?.message || r.text || "request failed", 250)}`);
  const d = r.data || {};
  const exitCode = d.status !== undefined && d.status !== "" && d.status !== null ? Number(d.status) : d.signal ? null : 0;
  return {
    provider: "wandbox",
    compiler,
    version: meta?.version || compiler,
    stdout: d.program_output || "",
    stderr: d.program_error || "",
    compiler_stdout: d.compiler_output || "",
    compiler_stderr: d.compiler_error || "",
    exit_code: Number.isFinite(exitCode) ? exitCode : null,
    signal: d.signal || undefined,
    args_note: argsNote,
    permlink: d.permlink || undefined,
  };
}

/* ---------------------------------- Paiza --------------------------------- */

async function paizaRun(language, code, stdin) {
  const created = await fetchJson(`${PAIZA_API}/create`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({ source_code: code, language, stdin: stdin ?? "", api_key: "guest" }).toString(),
    timeoutMs: 20000,
  });
  if (!created.ok || !created.data?.id) throw new Error(`Paiza create HTTP ${created.status}: ${truncate(created.text, 200)}`);
  const id = created.data.id;
  let status = created.data.status || "running";
  const deadline = Date.now() + 30000;
  while (status === "running" && Date.now() < deadline) {
    await sleep(700);
    const st = await fetchJson(`${PAIZA_API}/get_status?id=${encodeURIComponent(id)}&api_key=guest`, { timeoutMs: 10000 });
    status = st.data?.status || status;
  }
  const det = await fetchJson(`${PAIZA_API}/get_details?id=${encodeURIComponent(id)}&api_key=guest`, { timeoutMs: 10000 });
  if (!det.ok || !det.data) throw new Error(`Paiza details HTTP ${det.status}: ${truncate(det.text, 200)}`);
  const d = det.data;
  const buildErr = [d.build_stderr, d.build_stdout].filter(Boolean).join("\n");
  let stderr = `${d.stderr || ""}${d.result === "timeout" ? "\n[paiza] execution timed out" : ""}`.trim();
  if (d.result === "failure" && !stderr && buildErr) stderr = buildErr;
  return {
    provider: "paiza.io",
    compiler: `paiza:${language}`,
    version: language,
    stdout: d.stdout || "",
    stderr,
    compiler_stdout: d.build_stdout || "",
    compiler_stderr: d.build_stderr || "",
    exit_code: d.exit_code != null ? Number(d.exit_code) : null,
    signal: d.result === "timeout" ? "TIMEOUT" : undefined,
    result: d.result,
  };
}

defineTool({
  id: "run_code",
  label: "Sandboxed code runner (Wandbox / Paiza)",
  group: "code",
  brief: "Execute Python, JavaScript, TypeScript, C/C++, Java, Go, Rust, Ruby, PHP, Bash, C#, SQL, Lua and more in a remote sandbox; returns stdout/stderr and exit code.",
  description:
    "Run source code in a remote sandbox and return real output. Primary provider is Wandbox (https://wandbox.org, public API): picks the newest installed compiler for the requested language from the live /api/list.json (cached 10 minutes). Supported languages/aliases: python (python3, py), javascript (js, node), typescript (ts), c, cpp (c++, cxx), csharp (cs, c#), java (public class Main is auto-adapted to Wandbox's prog.java), go, rust, ruby, php, bash (sh, shell), lua, perl, r, sqlite3 (sql), swift, scala, elixir, haskell, erlang, julia, zig, nim, crystal, ocaml, groovy, d, pascal, lisp. If Wandbox fails, automatically falls back to Paiza.io's public runner API (python3, javascript, typescript, bash, ruby, php, c, cpp, java, go, rust, perl, r, csharp, elixir, haskell, scala, swift). Options: stdin, space-separated args (passed as runtime arguments where the compiler supports them), timeout_ms (advisory; sandboxes enforce their own 30s limits). Returns stdout, stderr, exit code, signal, compiler stdout/stderr when compilation produced output, provider, compiler version and elapsed time. Useful for maths, data wrangling, decoding, verifying exploit PoCs, testing regexes and generating payloads.",
  parameters: {
    type: "object",
    properties: {
      language: { type: "string", description: "Language or alias (python, py, js, ts, c, c++, java, go, rust, ruby, php, bash, sqlite3, ...)" },
      code: { type: "string", description: "Source code to execute" },
      stdin: { type: "string", description: "Optional stdin passed to the program" },
      args: { type: "string", description: "Optional space-separated command-line arguments" },
      timeout_ms: { type: "integer", description: "Advisory timeout in ms (default 10000, max 30000)" },
    },
    required: ["language", "code"],
  },
  timeoutMs: 100000,
  async execute(args) {
    const rawLang = String(args.language || "").trim().toLowerCase();
    const code = String(args.code ?? "");
    if (!rawLang) throw new Error("language is required");
    if (!code.trim()) throw new Error("code is required");
    if (code.length > 120000) throw new Error("code too large (max 120000 chars)");
    const canonical = resolveLanguage(rawLang);
    if (!canonical) {
      throw new Error(`unsupported language "${args.language}" — supported: ${Object.keys(LANGS).join(", ")} (plus aliases)`);
    }
    const entry = LANGS[canonical];
    const runTimeout = toInt(args.timeout_ms, 10000, 1000, 30000);
    const stdin = args.stdin != null ? String(args.stdin) : "";
    const argv = args.args ? String(args.args).split(/\s+/).filter(Boolean) : [];
    const started = Date.now();
    const cache = await loadWandboxCompilers();
    const compiler = pickCompiler(cache, canonical);
    const prepared = prepareCode(canonical, code);

    let res;
    let wandboxError;
    try {
      res = await wandboxRun(canonical, compiler, prepared, stdin, argv, cache);
    } catch (e) {
      wandboxError = errMessage(e);
      if (!entry.paiza) throw new Error(`Wandbox execution failed: ${wandboxError}`);
      try {
        res = await paizaRun(entry.paiza, prepared, stdin);
      } catch (e2) {
        throw new Error(`Wandbox failed (${wandboxError}); Paiza fallback also failed (${errMessage(e2)})`);
      }
    }

    const out = {
      language: canonical,
      requested_language: rawLang,
      provider: res.provider,
      version: res.version,
      run: {
        stdout: truncate(res.stdout || "", 40000),
        stderr: truncate(res.stderr || "", 20000),
        exit_code: res.exit_code,
        signal: res.signal,
      },
      elapsed_ms: Date.now() - started,
      requested_timeout_ms: runTimeout,
      note: res.provider === "wandbox"
        ? "Ran in the Wandbox remote sandbox (shared public runner; no access to your local machine)."
        : "Ran on the Paiza.io public runner after Wandbox failed.",
    };
    if (res.compiler_stdout || res.compiler_stderr) {
      out.compile = {
        stdout: truncate(res.compiler_stdout || "", 4000),
        stderr: truncate(res.compiler_stderr || "", 6000),
      };
    }
    if (res.args_note) out.args_note = res.args_note;
    if (res.signal) out.signal_note = res.signal === "SIGKILL" || res.signal === "TIMEOUT" ? "process killed (timeout or memory limit)" : `terminated by ${res.signal}`;
    if (res.permlink) out.permlink = res.permlink;
    if (wandboxError) out.fallback_reason = `Wandbox failed: ${truncate(wandboxError, 200)}`;
    return out;
  },
});
