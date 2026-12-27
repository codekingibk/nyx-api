import net from "node:net";

export function truncate(text, max = 8000) {
  const s = typeof text === "string" ? text : String(text ?? "");
  if (s.length <= max) return s;
  return s.slice(0, max) + `\n…[truncated ${s.length - max} chars]`;
}

export function errMessage(e) {
  if (!e) return "unknown error";
  if (typeof e === "string") return e;
  const msg = e.message || String(e);
  const code = e.code && !msg.includes(e.code) ? ` (${e.code})` : "";
  return msg + code;
}

export function safeJsonParse(text, fallback = null) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

export function toInt(value, def, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return def;
  const i = Math.trunc(n);
  if (min != null && i < min) return min;
  if (max != null && i > max) return max;
  return i;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function isIp(value) {
  return net.isIP(String(value || "").trim()) !== 0;
}

export function isIpv4(value) {
  return net.isIPv4(String(value || "").trim());
}

export async function runPool(items, concurrency, worker) {
  const list = Array.from(items);
  const results = new Array(list.length);
  let index = 0;
  const n = Math.max(1, Math.min(concurrency || 10, list.length || 1));
  const run = async () => {
    while (index < list.length) {
      const i = index++;
      try {
        results[i] = { ok: true, value: await worker(list[i], i) };
      } catch (e) {
        results[i] = { ok: false, error: errMessage(e) };
      }
    }
  };
  await Promise.all(Array.from({ length: n }, run));
  return results;
}

/** Normalize user-supplied target: strips whitespace and scheme/path when asked. */
export function cleanHost(value) {
  let s = String(value ?? "").trim();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  s = s.split("/")[0].split("?")[0].split("#")[0];
  s = s.replace(/^[^@]*@/, "");
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end > 0) return s.slice(1, end);
  }
  if (s.split(":").length === 2 && /^\d+$/.test(s.split(":")[1])) s = s.split(":")[0];
  return s;
}

export function cleanDomain(value) {
  const host = cleanHost(value).toLowerCase().replace(/\.$/, "");
  if (!host) return "";
  if (host.startsWith("*.")) return host.slice(2);
  return host;
}

export function normalizeUrl(value) {
  const raw = String(value ?? "").trim();
  if (!raw) throw new Error("url is required");
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
  let u;
  try {
    u = new URL(withScheme);
  } catch {
    throw new Error(`invalid URL: ${raw}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("only http:// and https:// URLs are supported");
  }
  return u;
}

export function randomId(prefix = "id") {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;
}

export function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function unique(arr) {
  return Array.from(new Set(arr));
}

export function chunk(arr, size) {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

/** Create an AbortController that aborts after ms or when the parent signal aborts. */
export function linkedAbort(parent, ms) {
  const ctrl = new AbortController();
  const timer = ms ? setTimeout(() => ctrl.abort(new Error(`timed out after ${ms}ms`)), ms) : null;
  const onAbort = () => ctrl.abort(parent?.reason || new Error("aborted"));
  if (parent) {
    if (parent.aborted) onAbort();
    else parent.addEventListener("abort", onAbort, { once: true });
  }
  return {
    signal: ctrl.signal,
    cleanup() {
      if (timer) clearTimeout(timer);
      parent?.removeEventListener("abort", onAbort);
    },
  };
}

export function bytesToHex(buf) {
  return Buffer.from(buf).toString("hex");
}

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input));
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input) {
  const s = String(input).replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  return Buffer.from(s + pad, "base64");
}
