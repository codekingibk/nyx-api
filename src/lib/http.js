import http from "node:http";
import https from "node:https";
import zlib from "node:zlib";
import { errMessage, normalizeUrl, truncate } from "./util.js";

export const DEFAULT_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

function decompress(buf, encoding) {
  const enc = String(encoding || "").toLowerCase();
  try {
    if (enc.includes("gzip")) return zlib.gunzipSync(buf);
    if (enc.includes("deflate")) return zlib.inflateSync(buf);
    if (enc.includes("br")) return zlib.brotliDecompressSync(buf);
  } catch {
    return buf;
  }
  return buf;
}

function singleRequest(url, opts, bodyBuf) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const lib = isHttps ? https : http;
    const headers = { ...(opts.headers || {}) };
    if (!Object.keys(headers).some((k) => k.toLowerCase() === "user-agent")) {
      headers["User-Agent"] = DEFAULT_UA;
    }
    if (!Object.keys(headers).some((k) => k.toLowerCase() === "accept")) {
      headers.Accept = "*/*";
    }
    if (bodyBuf != null) {
      if (!Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
        headers["Content-Length"] = String(bodyBuf.length);
      }
    }
    const reqOpts = {
      method: opts.method || "GET",
      headers,
      timeout: opts.timeoutMs || 15000,
      rejectUnauthorized: opts.insecure ? false : true,
      servername: opts.servername || (isHttps ? url.hostname : undefined),
    };
    const started = Date.now();
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      fn(value);
    };
    const req = lib.request(url, reqOpts, (res) => {
      const chunks = [];
      let size = 0;
      const maxBytes = opts.maxBytes || 1_500_000;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size <= maxBytes) chunks.push(chunk);
        else {
          res.destroy();
          done();
        }
      });
      const done = () => {
        let raw = Buffer.concat(chunks);
        const encoding = res.headers["content-encoding"];
        const decoded = decompress(raw, encoding);
        if (decoded.length > maxBytes) raw = decoded.subarray(0, maxBytes);
        else raw = decoded;
        const setCookies = Array.isArray(res.headers["set-cookie"]) ? res.headers["set-cookie"] : [];
        const flatHeaders = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (k === "set-cookie") continue;
          flatHeaders[k] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
        }
        finish(resolve, {
          url: url.toString(),
          status: res.statusCode || 0,
          statusText: res.statusMessage || "",
          headers: flatHeaders,
          setCookies,
          bodyBuffer: raw,
          body: raw.toString("utf8"),
          bytes: raw.length,
          elapsedMs: Date.now() - started,
        });
      };
      res.on("end", done);
      res.on("close", () => {
        if (!settled) done();
      });
      res.on("error", (e) => finish(reject, e));
    });
    const hardTimer = setTimeout(() => {
      req.destroy(new Error(`request timed out after ${opts.timeoutMs || 15000}ms`));
    }, (opts.timeoutMs || 15000) + 5000);
    req.on("timeout", () => req.destroy(new Error(`request timed out after ${opts.timeoutMs || 15000}ms`)));
    req.on("error", (e) => finish(reject, e));
    if (opts.signal) {
      if (opts.signal.aborted) req.destroy(opts.signal.reason || new Error("aborted"));
      else opts.signal.addEventListener("abort", () => req.destroy(opts.signal.reason || new Error("aborted")), { once: true });
    }
    if (bodyBuf != null) req.write(bodyBuf);
    req.end();
  });
}

/**
 * Full HTTP(S) request with manual redirect chain, decompression, raw header
 * control (Host override), insecure-TLS toggle, and response size caps.
 */
export async function httpRequest(input, opts = {}) {
  const {
    method = "GET",
    headers = {},
    body = null,
    timeoutMs = 15000,
    followRedirects = true,
    maxRedirects = 5,
    maxBytes = 1_500_000,
    insecure = false,
    servername,
    signal,
  } = opts;
  let url = input instanceof URL ? input : normalizeUrl(input);
  let currentMethod = String(method).toUpperCase();
  let bodyBuf = body == null ? null : Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  const redirects = [];
  let res;
  const started = Date.now();
  for (let hop = 0; hop <= maxRedirects; hop++) {
    res = await singleRequest(url, { method: currentMethod, headers, timeoutMs, maxBytes, insecure, servername, signal }, bodyBuf);
    res.redirects = redirects;
    res.totalMs = Date.now() - started;
    const location = res.headers.location;
    if (!followRedirects || !location || ![301, 302, 303, 307, 308].includes(res.status)) {
      res.finalUrl = url.toString();
      return res;
    }
    redirects.push({ status: res.status, url: url.toString(), location });
    let next;
    try {
      next = new URL(location, url);
    } catch {
      res.finalUrl = url.toString();
      return res;
    }
    if (next.protocol !== "http:" && next.protocol !== "https:") {
      res.finalUrl = url.toString();
      return res;
    }
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === "POST")) {
      currentMethod = "GET";
      bodyBuf = null;
    }
    url = next;
  }
  res.finalUrl = url.toString();
  return res;
}

/** Compact JSON/API fetch helper (global fetch). */
export async function fetchJson(url, opts = {}) {
  const { timeoutMs = 20000, headers = {}, method = "GET", body, signal } = opts;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const onAbort = () => ctrl.abort();
  if (signal) {
    if (signal.aborted) ctrl.abort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  try {
    const res = await fetch(url, {
      method,
      headers: { "User-Agent": opts.userAgent || "nyx-agent/2.0", ...headers },
      body: body == null ? undefined : typeof body === "string" ? body : JSON.stringify(body),
      signal: ctrl.signal,
      redirect: "follow",
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
    return { ok: res.ok, status: res.status, data, text, headers: res.headers, url: res.url || url };
  } catch (e) {
    if (ctrl.signal.aborted) throw new Error(`request to ${url} timed out after ${timeoutMs}ms`);
    throw new Error(`${errMessage(e)} (${url})`);
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onAbort);
  }
}

/** Convenience fetch with text body cap. */
export async function fetchText(url, opts = {}) {
  const { timeoutMs = 20000, headers = {}, signal } = opts;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const onAbort = () => ctrl.abort();
  if (signal) {
    if (signal.aborted) ctrl.abort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": DEFAULT_UA, ...headers },
      signal: ctrl.signal,
      redirect: "follow",
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, text, headers: res.headers, url: res.url || url };
  } catch (e) {
    if (ctrl.signal.aborted) throw new Error(`request to ${url} timed out after ${timeoutMs}ms`);
    throw new Error(`${errMessage(e)} (${url})`);
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onAbort);
  }
}

export function headerValue(headers, name) {
  const key = String(name).toLowerCase();
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === key) return v;
  }
  return undefined;
}

export function bodyPreview(body, max = 600) {
  const clean = String(body || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return truncate(clean, max);
}
