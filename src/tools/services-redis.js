import { defineTool } from "../registry.js";
import { scriptedExchange } from "../lib/session.js";
import { cleanHost, toInt, truncate, unique } from "../lib/util.js";

function cleanText(s) {
  return String(s || "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "");
}

function parseInfo(text) {
  const info = {};
  for (const line of cleanText(text).split(/\r?\n/)) {
    const m = line.match(/^([a-z0-9_]+):(.+)$/i);
    if (m && !(m[1] in info)) info[m[1]] = m[2].trim();
  }
  return info;
}

function parseScanKeys(text) {
  const m = cleanText(text).match(/\*2\r\n\$\d+\r\n\d+\r\n\*(\d+)\r\n((?:\$\d+\r\n[^\r]*\r\n)*)/);
  if (!m) return [];
  const keys = [];
  const re = /\$(\d+)\r\n([^\r]*)\r\n/g;
  let k;
  while ((k = re.exec(m[2]))) keys.push(k[2]);
  return keys.slice(0, 40);
}

function redisCommands(auth) {
  const cmds = [];
  if (auth) cmds.push(`AUTH ${auth}`);
  cmds.push("PING", "INFO server", "INFO clients", "INFO keyspace", "DBSIZE", "CONFIG GET dir", "CONFIG GET dbfilename", "CONFIG GET protected-mode", "CONFIG GET appendonly", "CLIENT LIST", "SCAN 0 COUNT 15");
  return cmds;
}

defineTool({
  id: "redis_audit",
  label: "Redis unauthenticated audit",
  group: "services",
  brief: "Check Redis for missing auth, exposed INFO/config/keys, protected-mode, Lua/command exposure and sensitive key names.",
  description:
    "Connect to a Redis server and audit it with read-only commands. Detects NOAUTH protection, confirms unauthenticated PING/INFO access, optionally authenticates with a supplied password, reads server/clients/keyspace INFO, CONFIG GET dir/dbfilename/protected-mode/appendonly, DBSIZE, CLIENT LIST and SCAN keys, then flags missing authentication, disabled protected mode, exposed persistence paths, and sensitive key names (session, token, password, user, admin, otp, email).",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Redis host" },
      port: { type: "integer", description: "Redis port (default 6379)" },
      password: { type: "string", description: "Optional password to test AUTH" },
      timeout_ms: { type: "integer", description: "Total read window ms (default 3000, max 10000)" },
    },
    required: ["host"],
  },
  timeoutMs: 40000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 6379, 1, 65535);
    const readMs = toInt(args.timeout_ms, 3000, 800, 10000);
    const payload = redisCommands(args.password ? String(args.password) : "").join("\r\n") + "\r\n";
    const ex = await scriptedExchange(host, port, { steps: [{ label: "redis", send: payload }], finalReadMs: readMs, connectMs: 8000 });
    if (!ex.connected && !ex.bytes) throw new Error(`could not connect to ${host}:${port}: ${ex.error || "no response"}`);
    const raw = cleanText(ex.data);
    const noAuthSent = /-NOAUTH/i.test(raw);
    const wrongPass = /-WRONGPASS|-ERR invalid password|-ERR Client sent AUTH/i.test(raw);
    const pong = /\+PONG/.test(raw);
    const info = parseInfo(raw);
    const authOk = !!args.password && !wrongPass && !noAuthSent && pong;
    const unauthAccess = pong && !noAuthSent;
    const findBulk = (cmd) => {
      const re = new RegExp(`\\$${cmd.length}\\r\\n${cmd.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\r\\n\\$\\d+\\r\\n([^\\r]*)`, "i");
      // CONFIG GET responses: *2\r\n$<len>\r\n<key>\r\n$<len>\r\n<value>\r\n — fall back to scanning following bulk pairs
      const idx = raw.search(new RegExp(`\\*2\\r\\n\\$\\d+\\r\\n${cmd.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\r\\n`, "i"));
      if (idx < 0) return undefined;
      const after = raw.slice(idx);
      const mm = after.match(/^\*2\r\n\$\d+\r\n[^\r]*\r\n\$\d+\r\n([^\r]*)\r\n/);
      if (mm) return mm[1];
      const fb = after.match(re);
      return fb?.[1];
    };
    const config = {
      dir: findBulk("dir"),
      dbfilename: findBulk("dbfilename"),
      protected_mode: findBulk("protected-mode"),
      appendonly: findBulk("appendonly"),
    };
    const keys = unauthAccess || authOk ? parseScanKeys(raw) : [];
    const sensitiveKeys = keys.filter((k) => /session|token|passw|pwd|secret|user|admin|auth|otp|email|credit|card|apikey|api_key|jwt|cookie/i.test(k));
    const dbsizeMatch = raw.match(/:(\d+)\r\n/);
    const clientLines = raw.split(/\r?\n/).filter((l) => /^(id|addr|name|age|idle|flags|db|sub|cmd)=/.test(l));
    const findings = [];
    let verdict;
    if (noAuthSent && !args.password) {
      verdict = "auth_required";
      findings.push({ severity: "info", issue: "Redis requires authentication (NOAUTH) — not exposed without credentials" });
    } else if (wrongPass) {
      verdict = "auth_required_password_rejected";
      findings.push({ severity: "info", issue: "Redis requires authentication; supplied password was rejected" });
    } else if (unauthAccess || authOk) {
      verdict = unauthAccess ? "unauthenticated_access" : "authenticated_access";
      if (unauthAccess) findings.push({ severity: "critical", issue: "Redis allows unauthenticated access (PING → +PONG, INFO/CONFIG readable) — remote data access, often RCE via CONFIG SET dir/dbfilename or SLAVEOF/module load" });
      if (config.protected_mode === "no") findings.push({ severity: "high", issue: "protected-mode is disabled while authentication is " + (unauthAccess ? "absent" : "configured") });
      if (config.dir) findings.push({ severity: "medium", issue: `Persistence directory exposed: dir=${config.dir}${config.dbfilename ? `, dbfilename=${config.dbfilename}` : ""} — writable via CONFIG SET for webshell/authorized_keys drops` });
      if (config.appendonly === "yes") findings.push({ severity: "low", issue: "AOF persistence enabled" });
      if (keys.length) findings.push({ severity: unauthAccess ? "high" : "medium", issue: `${keys.length} key(s) readable via SCAN: ${keys.slice(0, 15).join(", ")}` });
      if (sensitiveKeys.length) findings.push({ severity: unauthAccess ? "critical" : "high", issue: `Sensitive-looking keys present: ${sensitiveKeys.slice(0, 15).join(", ")}` });
      if (/config_file:/.test(raw) && /CONFIG/i.test(raw)) findings.push({ severity: "info", issue: "CONFIG command appears available (CONFIG GET responded) — check CONFIG SET/module load abuse potential" });
      if (clientLines.length) findings.push({ severity: "info", issue: `${clientLines.length} connected client(s) visible via CLIENT LIST` });
    } else {
      verdict = "not_redis_or_unreachable";
      findings.push({ severity: "info", issue: "No Redis protocol response (PING did not return +PONG)" });
    }
    const server = {};
    for (const k of ["redis_version", "redis_mode", "os", "arch_bits", "process_id", "tcp_port", "uptime_in_seconds", "run_id", "executable", "config_file", "io_threads_active"]) {
      if (info[k] != null) server[k] = info[k];
    }
    const clients = {};
    for (const k of ["connected_clients", "blocked_clients", "maxclients"]) if (info[k] != null) clients[k] = info[k];
    const keyspace = {};
    for (const [k, v] of Object.entries(info)) if (/^db\d+$/.test(k)) keyspace[k] = v;
    return {
      host,
      port,
      verdict,
      requires_auth: noAuthSent,
      unauth_access: unauthAccess,
      authenticated: authOk,
      version: info.redis_version,
      server,
      clients,
      keyspace,
      config,
      dbsize: dbsizeMatch ? Number(dbsizeMatch[1]) : undefined,
      sampled_keys: keys,
      sensitive_keys: sensitiveKeys,
      transcript: truncate(ex.data, 6000),
      findings,
      note: "Read-only audit: no configuration was modified.",
    };
  },
});

/* ------------------------------ memcached_audit --------------------------- */

function parseStats(text) {
  const stats = {};
  for (const m of cleanText(text).matchAll(/^STAT ([^\s]+) ([^\r\n]*)$/gm)) {
    if (!(m[1] in stats)) stats[m[1]] = m[2];
  }
  return stats;
}

defineTool({
  id: "memcached_audit",
  label: "Memcached exposure audit",
  group: "services",
  brief: "Check Memcached for unauthenticated stats/version access, cached key names via lru_crawler metadump, and sensitive keys.",
  description:
    "Connect to a Memcached server over TCP and run read-only commands: version, stats, stats items, stats slabs and lru_crawler metadump all (to list cached key names without values). Flags unauthenticated access, reports version, uptime, item/connection counters, cache hit ratio, and sensitive cached key names. Does not read item values or modify the cache.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Memcached host" },
      port: { type: "integer", description: "Memcached port (default 11211)" },
      dump_keys: { type: "boolean", description: "Run lru_crawler metadump all to list keys (default true)" },
      timeout_ms: { type: "integer", description: "Read window ms (default 2500, max 8000)" },
    },
    required: ["host"],
  },
  timeoutMs: 30000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 11211, 1, 65535);
    const readMs = toInt(args.timeout_ms, 2500, 800, 8000);
    const cmds = ["version", "stats", "stats items", "stats slabs"];
    if (args.dump_keys !== false) cmds.push("lru_crawler metadump all");
    const ex = await scriptedExchange(host, port, { steps: [{ label: "memcached", send: cmds.join("\r\n") + "\r\n" }], finalReadMs: readMs, connectMs: 8000 });
    if (!ex.connected && !ex.bytes) throw new Error(`could not connect to ${host}:${port}: ${ex.error || "no response"}`);
    const raw = cleanText(ex.data);
    const stats = parseStats(raw);
    const version = raw.match(/^VERSION ([^\r\n]+)/m)?.[1];
    const notFound = /^ERROR/m.test(raw) && !version;
    const accessible = !!version || Object.keys(stats).length > 0;
    const keys = [];
    if (args.dump_keys !== false) {
      for (const m of raw.matchAll(/^key=([^&\s]+)/gm)) {
        try {
          keys.push(decodeURIComponent(m[1]));
        } catch {
          keys.push(m[1]);
        }
      }
    }
    const uniqueKeys = unique(keys).slice(0, 100);
    const sensitive = uniqueKeys.filter((k) => /session|token|passw|pwd|secret|user|admin|auth|otp|email|credit|card|apikey|api_key|jwt|cookie|profile/i.test(k));
    const hits = Number(stats.get_hits || 0);
    const misses = Number(stats.get_misses || 0);
    const findings = [];
    if (accessible) {
      findings.push({ severity: "high", issue: `Memcached is accessible without authentication (version ${version || "unknown"}) — cached data can be read, poisoned (SET) and cache flushed (flush_all)` });
      findings.push({ severity: "info", issue: `Version banner: ${version || "n/a"}; known issues: <1.5.6 UDP amplification (CVE-2018-1000115), <1.6.0 SASL not enabled by default when compiled without it` });
      if (uniqueKeys.length) findings.push({ severity: "medium", issue: `${uniqueKeys.length} cached key(s) enumerated via lru_crawler metadump: ${uniqueKeys.slice(0, 15).join(", ")}` });
      if (sensitive.length) findings.push({ severity: "high", issue: `Sensitive-looking cache keys found: ${sensitive.slice(0, 15).join(", ")}` });
      if (stats.stats_reset) findings.push({ severity: "low", issue: `Cache stats last reset: ${new Date(Number(stats.stats_reset) * 1000).toISOString?.() || stats.stats_reset}` });
    } else {
      findings.push({ severity: "info", issue: "Service did not respond like Memcached (no VERSION/STAT lines)" });
    }
    return {
      host,
      port,
      accessible,
      protected: !accessible && !notFound ? undefined : false,
      version,
      uptime_seconds: stats.uptime ? Number(stats.uptime) : undefined,
      curr_connections: stats.curr_connections ? Number(stats.curr_connections) : undefined,
      total_items: stats.total_items ? Number(stats.total_items) : undefined,
      curr_items: stats.curr_items ? Number(stats.curr_items) : undefined,
      bytes: stats.bytes ? Number(stats.bytes) : undefined,
      limit_maxbytes: stats.limit_maxbytes ? Number(stats.limit_maxbytes) : undefined,
      get_hits: hits,
      get_misses: misses,
      hit_ratio: hits + misses > 0 ? Math.round((hits / (hits + misses)) * 1000) / 1000 : undefined,
      keys_enumerated: uniqueKeys.length,
      keys: uniqueKeys,
      sensitive_keys: sensitive,
      findings,
      transcript: truncate(ex.data, 5000),
      note: "Read-only audit: item values were not requested and no keys were modified.",
    };
  },
});
