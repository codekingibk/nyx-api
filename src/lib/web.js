import crypto from "node:crypto";
import { headerValue, httpRequest } from "./http.js";
import { normalizeUrl, truncate, unique } from "./util.js";

export function listFrom(value) {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  return String(value ?? "")
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Normalize a request context for parameter-injection tools.
 * Supports GET/HEAD query injection, form-urlencoded POST, JSON POST and raw body with {{param}} placeholders.
 */
export function buildCtx(args) {
  const url = normalizeUrl(args.url);
  let method = String(args.method || "").trim().toUpperCase();
  const hasData = args.data != null && String(args.data) !== "";
  if (!method) method = hasData ? "POST" : "GET";
  const data = hasData ? String(args.data) : null;
  const headers = {};
  if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
    for (const [k, v] of Object.entries(args.headers)) if (v != null) headers[k] = String(v);
  }
  const ct = headerValue(headers, "content-type") || "";
  let kind = "query";
  let form = null;
  let jsonBody = null;
  if (hasData) {
    if (/json/i.test(ct) || (!ct && /^\s*[{[]/.test(data))) {
      try {
        jsonBody = JSON.parse(data);
        kind = "json";
        if (!ct) headers["Content-Type"] = "application/json";
      } catch {
        kind = "raw";
      }
    } else {
      kind = "form";
      form = new URLSearchParams(data);
      if (!ct) headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
  } else if (method !== "GET" && method !== "HEAD") {
    kind = "form";
    form = new URLSearchParams();
    if (!ct) headers["Content-Type"] = "application/x-www-form-urlencoded";
  } else {
    kind = "query";
  }
  let params = listFrom(args.params);
  if (!params.length) {
    if (method === "GET" || method === "HEAD") params = unique([...url.searchParams.keys()]);
    else if (kind === "form" && form) params = unique([...form.keys()]);
    else if (kind === "json" && jsonBody && typeof jsonBody === "object" && !Array.isArray(jsonBody)) params = Object.keys(jsonBody);
  }
  return { url, method, headers, data, kind, form, jsonBody, params, rawCt: ct };
}

/** Build a single probe request from a context, injecting `value` into `param`. */
export function ctxRequest(ctx, param, value, opts = {}) {
  const url = new URL(ctx.url.toString());
  const headers = { ...ctx.headers };
  let body = null;
  if (ctx.method === "GET" || ctx.method === "HEAD") {
    url.searchParams.set(param, String(value));
  } else if (ctx.kind === "json") {
    const obj = Array.isArray(ctx.jsonBody) ? ctx.jsonBody : { ...(ctx.jsonBody || {}) };
    if (!Array.isArray(obj)) obj[param] = value;
    body = JSON.stringify(obj);
  } else if (ctx.kind === "form") {
    const f = new URLSearchParams(ctx.form || undefined);
    f.set(param, String(value));
    body = f.toString();
    if (!headerValue(headers, "content-type")) headers["Content-Type"] = "application/x-www-form-urlencoded";
  } else if (ctx.kind === "raw") {
    if (ctx.data.includes(`{{${param}}}`)) {
      body = ctx.data.split(`{{${param}}}`).join(String(value));
    } else if (ctx.data.includes("{param}")) {
      body = ctx.data.split("{param}").join(String(value));
    } else {
      const f = new URLSearchParams(ctx.data);
      f.set(param, String(value));
      body = f.toString();
      headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
  } else {
    url.searchParams.set(param, String(value));
  }
  return httpRequest(url, {
    method: ctx.method,
    headers,
    body,
    followRedirects: opts.followRedirects === true,
    maxRedirects: opts.maxRedirects ?? 3,
    timeoutMs: opts.timeoutMs ?? 12000,
    maxBytes: opts.maxBytes ?? 400000,
    insecure: opts.insecure === true,
    signal: opts.signal,
    servername: opts.servername,
  });
}

/** Baseline request with context exactly as supplied. */
export function ctxBaseline(ctx, opts = {}) {
  return httpRequest(ctx.url.toString(), {
    method: ctx.method,
    headers: { ...ctx.headers },
    body: ctx.data,
    followRedirects: opts.followRedirects === true,
    maxRedirects: opts.maxRedirects ?? 3,
    timeoutMs: opts.timeoutMs ?? 12000,
    maxBytes: opts.maxBytes ?? 400000,
    insecure: opts.insecure === true,
    signal: opts.signal,
  });
}

export function bodyHash(body) {
  return crypto.createHash("sha1").update(String(body || "")).digest("hex").slice(0, 16);
}

export function fingerprint(res) {
  return {
    status: res.status,
    bytes: res.bytes,
    hash: bodyHash(res.body),
    title: String(res.body || "").match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 120) || undefined,
    location: headerValue(res.headers, "location"),
    elapsed_ms: res.elapsedMs,
  };
}

export function similarity(a, b) {
  const la = String(a || "").length;
  const lb = String(b || "").length;
  if (la === 0 && lb === 0) return 1;
  const lenScore = 1 - Math.abs(la - lb) / Math.max(la, lb, 1);
  const sa = String(a || "").slice(0, 3000);
  const sb = String(b || "").slice(0, 3000);
  const setA = new Set(sa.split(/\s+/).filter(Boolean));
  const setB = new Set(sb.split(/\s+/).filter(Boolean));
  let common = 0;
  for (const t of setA) if (setB.has(t)) common++;
  const wordScore = setA.size && setB.size ? (2 * common) / (setA.size + setB.size) : 1;
  return Math.round((lenScore * 0.4 + wordScore * 0.6) * 1000) / 1000;
}

export function responseDiff(baseline, probe) {
  const sameStatus = baseline.status === probe.status;
  const sim = similarity(baseline.body, probe.body);
  const sameHash = bodyHash(baseline.body) === bodyHash(probe.body);
  return { same_status: sameStatus, same_hash: sameHash, similarity: sim, body_changed: !sameHash && sim < 0.985 };
}

export function encodings(payload, kinds) {
  const out = [];
  const add = (name, value) => out.push({ encoding: name, payload: value });
  for (const kind of kinds) {
    if (kind === "raw") add("raw", payload);
    else if (kind === "url") add("url", encodeURIComponent(payload));
    else if (kind === "double_url") add("double_url", encodeURIComponent(encodeURIComponent(payload)));
    else if (kind === "html") add("html", payload.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"));
    else if (kind === "base64") add("base64", Buffer.from(payload).toString("base64"));
    else if (kind === "hex") add("hex", Buffer.from(payload).toString("hex"));
    else if (kind === "unicode") add("unicode", Array.from(payload).map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""));
    else if (kind === "null_byte") add("null_byte", payload + "%00");
  }
  return out;
}

export function collectSetCookies(res) {
  return Array.isArray(res.setCookies) ? res.setCookies : [];
}

export function previewBody(res, max = 400) {
  return truncate(
    String(res.body || "")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim(),
    max
  );
}
