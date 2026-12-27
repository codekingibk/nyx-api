import net from "node:net";
import tls from "node:tls";
import { errMessage } from "./util.js";

/**
 * Stateful line-oriented TCP/TLS session for multi-step protocol auditing.
 * steps: [{ label, send?: string|Buffer, waitFor?: RegExp, timeoutMs?: number }]
 * Each step: sends `send` immediately (if any), then waits up to timeoutMs for `waitFor`
 * to match data received since the previous step. Steps without waitFor advance after a short settle.
 */
export function scriptedExchange(host, port, opts = {}) {
  const {
    tls: useTls = false,
    servername,
    insecure = true,
    connectMs = 8000,
    defaultTimeoutMs = 4000,
    steps = [],
    finalReadMs = 600,
    maxBytes = 131072,
  } = opts;
  const started = Date.now();
  return new Promise((resolve) => {
    let socket;
    let settled = false;
    let buf = "";
    let totalBytes = 0;
    let stepIndex = 0;
    let cursor = 0;
    let stepTimer = null;
    let connectTimer = null;
    let connectFailed = false;
    const transcript = [];
    let current = null;

    const finish = (error) => {
      if (settled) return;
      settled = true;
      if (stepTimer) clearTimeout(stepTimer);
      if (connectTimer) clearTimeout(connectTimer);
      if (current) {
        current.received = buf.slice(cursor);
        transcript.push(current);
      }
      try { socket?.destroy(); } catch { /* noop */ }
      resolve({
        connected: !connectFailed,
        host,
        port,
        tls: useTls,
        transcript,
        data: buf,
        bytes: totalBytes,
        elapsedMs: Date.now() - started,
        error: error || undefined,
      });
    };

    const advance = () => {
      if (stepTimer) { clearTimeout(stepTimer); stepTimer = null; }
      if (current) {
        current.received = buf.slice(cursor);
        transcript.push(current);
        cursor = buf.length;
        current = null;
      }
      const step = steps[stepIndex++];
      if (!step) {
        if (finalReadMs > 0) stepTimer = setTimeout(() => finish(), finalReadMs);
        else finish();
        return;
      }
      current = { label: step.label || `step${stepIndex}`, sent: step.send != null ? String(step.send) : null, received: "" };
      const timeoutMs = step.timeoutMs ?? defaultTimeoutMs;
      if (step.send != null) {
        try {
          socket.write(Buffer.isBuffer(step.send) ? step.send : Buffer.from(String(step.send)));
        } catch (e) {
          finish(`write failed: ${errMessage(e)}`);
          return;
        }
      }
      if (step.waitFor == null) {
        stepTimer = setTimeout(advance, 250);
        return;
      }
      const checkMatch = () => step.waitFor.test(buf.slice(cursor));
      if (checkMatch()) {
        stepTimer = setTimeout(advance, 40);
        return;
      }
      pendingCheck = checkMatch;
      stepTimer = setTimeout(() => {
        pendingCheck = null;
        advance();
      }, timeoutMs);
    };
    let pendingCheck = null;

    const start = () => {
      if (connectTimer) clearTimeout(connectTimer);
      advance();
    };

    try {
      if (useTls) socket = tls.connect({ host, port, servername: servername || undefined, rejectUnauthorized: !insecure });
      else socket = net.connect({ host, port });
    } catch (e) {
      connectFailed = true;
      finish(errMessage(e));
      return;
    }
    connectTimer = setTimeout(() => {
      if (totalBytes === 0) connectFailed = true;
      finish(`connect timeout after ${connectMs}ms`);
    }, connectMs);
    const ready = useTls ? "secureConnect" : "connect";
    socket.once(ready, start);
    socket.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        finish("max bytes reached");
        return;
      }
      buf += chunk.toString("latin1");
      if (pendingCheck && pendingCheck()) {
        pendingCheck = null;
        if (stepTimer) { clearTimeout(stepTimer); stepTimer = null; }
        stepTimer = setTimeout(advance, 40);
      }
    });
    socket.on("end", () => finish());
    socket.on("close", () => finish());
    socket.on("error", (e) => {
      if (totalBytes === 0) connectFailed = true;
      finish(e.code || e.message || "socket error");
    });
  });
}
