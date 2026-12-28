import { defineTool } from "../registry.js";

// Bridge to the NYX Kali box (nyx-kali on Render): a real Kali rolling desktop with an
// authenticated exec gateway. Env on nyx-api: KALI_URL, KALI_TOKEN.

const RETRYABLE = new Set([502, 503, 504]);
const DEADLINE_MS = 118000;

function kaliConfig() {
  const url = (process.env.KALI_URL || "").trim().replace(/\/+$/, "");
  const token = (process.env.KALI_TOKEN || "").trim();
  if (!url || !token) throw new Error("Kali box is not wired: set KALI_URL and KALI_TOKEN on nyx-api.");
  return { url, token };
}

async function kaliRequest(path, opts = {}) {
  const { method = "GET", body, timeoutMs = 30000, attempts = 2 } = opts;
  const { url, token } = kaliConfig();
  const deadline = Date.now() + DEADLINE_MS;
  let lastErr = null;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    const remaining = deadline - Date.now();
    if (remaining < 1500) break;
    const perAttempt = Math.max(4000, Math.min(timeoutMs, remaining));
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), perAttempt);
    let retryable = false;
    try {
      const res = await fetch(`${url}${path}`, {
        method,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-Kali-Token": token,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      const text = await res.text();
      let data;
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text.slice(0, 2000) };
      }
      clearTimeout(timer);
      if (res.ok) return data;
      const msg = `kali gateway HTTP ${res.status}: ${data.error || text.slice(0, 300) || res.statusText}`;
      if (!RETRYABLE.has(res.status)) throw new Error(msg);
      lastErr = new Error(msg);
      retryable = true;
    } catch (e) {
      clearTimeout(timer);
      if (e && e.__kaliFinal) throw e;
      // Non-retryable HTTP errors thrown above are already final.
      if (!retryable && /^kali gateway HTTP (?!502|503|504)/.test(String(e?.message || ""))) throw e;
      const reason = e?.name === "AbortError" ? `request timed out after ${perAttempt}ms` : (e?.cause?.code || e?.message || String(e));
      lastErr = new Error(`kali box unreachable: ${reason}`);
      retryable = true;
    }
    if (retryable && attempt < attempts) {
      const waitMs = Math.min(7000, Math.max(0, deadline - Date.now() - 2500));
      if (waitMs < 1000) break;
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }
  throw new Error(
    `${lastErr?.message || "kali box unreachable"} — the Render free instance sleeps after 15 min idle and may still be waking; try again in about 45s.`
  );
}

defineTool({
  id: "kali_exec",
  label: "Kali box shell",
  group: "kali",
  timeoutMs: 128000,
  brief: "Run any command inside the real Kali Linux box (msfconsole, nmap, sqlmap, hydra, hashcat, john, aircrack-ng, gobuster, ffuf, nuclei, responder, impacket, netexec, gdb, radare2, etc.) as the desktop user nyx.",
  description:
    "Execute a shell command on the NYX Kali box: a full Kali rolling desktop (LXDE + VNC + GUI) running on Render, separate from this backend. " +
    "The command runs through `bash -lc` as the unprivileged desktop user `nyx` (HOME=/home/nyx). Render's sandbox sets NoNewPrivs and drops NET_RAW/NET_ADMIN, so `sudo`, privilege escalation and raw-socket tricks (nmap -sS/-O, tcpdump, arp-scan, masscan, aircrack monitor mode) fail; use userland/connect techniques instead, e.g. `nmap -sT -sV -Pn` for port and service scans. DISPLAY=:1 is exported, so GUI apps can be launched too. " +
    "Use this whenever the job needs a real Kali tool, a persistent workspace or files on the box. " +
    "Params: command (string, required), timeout_ms (default 30000, min 1000, max 120000), cwd (absolute path on the box, default /home/nyx). " +
    "Return JSON has ok, exit_code, stdout, stderr, timed_out, duration_ms. Output is capped at 200KB per stream. " +
    "For long-running commands either raise timeout_ms or detach them (nohup ... >/tmp/job.log 2>&1 &). For GUI apps append `>/dev/null 2>&1 &` so the shell returns. " +
    "First call after 15+ minutes idle can take 30-60s while Render wakes the box.",
  parameters: {
    type: "object",
    properties: {
      command: { type: "string", description: "Shell command line to run on the Kali box with bash -lc." },
      timeout_ms: { type: "integer", description: "Command timeout in milliseconds (1000-120000, default 30000)." },
      cwd: { type: "string", description: "Absolute working directory on the Kali box (default /home/nyx)." },
    },
    required: ["command"],
  },
  async execute(args) {
    const command = typeof args?.command === "string" ? args.command : "";
    if (!command.trim()) throw new Error("command is required");
    const timeout = Math.min(120000, Math.max(1000, Math.round(Number(args?.timeout_ms) || 30000)));
    const cwd = typeof args?.cwd === "string" && args.cwd.startsWith("/") ? args.cwd : undefined;
    const data = await kaliRequest("/api/exec", {
      method: "POST",
      body: { command, timeout_ms: timeout, ...(cwd ? { cwd } : {}) },
      timeoutMs: timeout + 60000,
      attempts: 2,
    });
    return data;
  },
});

defineTool({
  id: "kali_status",
  label: "Kali box status",
  group: "kali",
  timeoutMs: 122000,
  brief: "Health and inventory of the NYX Kali box: container uptime, load, cgroup RAM/CPU, file caps, desktop/Xvnc state, installed Kali tools, top processes.",
  description:
    "Check the NYX Kali box before or after running tools on it: returns hostname, container uptime (uptime_s; host_uptime_s separately), load average, cgroup RAM and CPU quota with usage, sandbox flags (NoNewPrivs, uid, sudo/raw sockets unavailable), remaining file capabilities (file_caps should be empty so tools like nmap exec cleanly), desktop display/X11 socket/Xvnc state, the list of installed Kali tool binaries, and the top processes by memory. " +
    "Also use it to wake the box (Render free instance sleeps after 15 minutes idle). No parameters.",
  parameters: { type: "object", properties: {} },
  async execute() {
    return kaliRequest("/api/status", { method: "GET", timeoutMs: 100000, attempts: 2 });
  },
});
