import crypto from "node:crypto";
import { defineTool } from "../registry.js";
import { fetchJson, fetchText } from "../lib/http.js";
import { truncate } from "../lib/util.js";

function hibpHeaders(apiKey) {
  const h = { "User-Agent": "nyx-agent/2.0", Accept: "application/json" };
  if (apiKey) h["hibp-api-key"] = apiKey;
  return h;
}

async function passwordRange(password, signal) {
  const sha1 = crypto.createHash("sha1").update(String(password), "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  const res = await fetchText(`https://api.pwnedpasswords.com/range/${prefix}`, {
    timeoutMs: 15000,
    headers: { "User-Agent": "nyx-agent/2.0", "Add-Padding": "true", "Query-String-Format": "plain" },
    signal,
  });
  if (!res.ok) throw new Error(`Pwned Passwords range API returned HTTP ${res.status}`);
  let count = 0;
  for (const line of String(res.text || "").split(/\r?\n/)) {
    const [suf, c] = line.trim().split(":");
    if (suf && suf.toUpperCase() === suffix) {
      count = Number(c) || 0;
      break;
    }
  }
  return { prefix, pwned: count > 0, count, sha1_prefix: prefix, sha1_suffix_length: suffix.length };
}

defineTool({
  id: "pwned_check",
  label: "Breach & pwned password check",
  group: "intel",
  brief: "Check passwords against Pwned Passwords (k-anonymity, no key) and emails against Have I Been Pwned breaches (optional API key).",
  description:
    "Breach exposure lookup. Action `password`: queries the Have I Been Pwned Pwned Passwords range API using k-anonymity (only the first 5 SHA-1 hex chars leave the server; the password never does) and returns exposure count plus a strength note; works without any API key. Action `account`: checks an email/username against HIBP v3 breachedaccount (requires a HIBP API key passed as api_key — returns breach names, dates, data classes, and paste exposure). Action `breaches`: lists all breaches in HIBP (name, title, date, pwn count, data classes, description) — may require a key; without one, public breach metadata is attempted and errors are reported clearly. Action `paste`: paste exposure for an email (requires HIBP key).",
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["password", "account", "breaches", "paste"], description: "Lookup type (default password)" },
      password: { type: "string", description: "Password to check (action=password; only SHA-1 prefix is sent)" },
      email: { type: "string", description: "Email address or username (action=account/paste)" },
      api_key: { type: "string", description: "Optional HIBP API key (required for account/paste; helps for breaches)" },
      truncate_response: { type: "boolean", description: "Hide breach descriptions (default true)" },
    },
  },
  timeoutMs: 30000,
  async execute(args) {
    const action = String(args.action || "password").toLowerCase();
    const apiKey = args.api_key ? String(args.api_key).trim() : "";
    if (action === "password") {
      if (args.password == null || String(args.password) === "") throw new Error("password is required");
      const r = await passwordRange(args.password);
      const pwLen = String(args.password).length;
      let severity = "info";
      let advice;
      if (r.pwned) {
        severity = r.count >= 10000 ? "critical" : r.count >= 100 ? "high" : "medium";
        advice = `Found in ${r.count.toLocaleString("en-US")} breach records — do not use; deploy a compromised-password check (k-anonymity) in your own services.`;
      } else {
        advice = "Not found in the Pwned Passwords corpus, but absence from the corpus does not prove strength.";
      }
      return {
        action,
        pwned: r.pwned,
        exposure_count: r.count,
        severity,
        sha1_prefix_sent: r.prefix,
        k_anonymity: "Only the 5-char SHA-1 prefix was sent to api.pwnedpasswords.com; the full password never left this server.",
        password_length: pwLen,
        advice,
      };
    }
    if (action === "account" || action === "paste") {
      if (!args.email) throw new Error("email is required");
      if (!apiKey) throw new Error("HIBP API key is required for account/paste lookups — pass api_key (hibp-api-key). The password action works without a key via k-anonymity.");
      const acct = encodeURIComponent(String(args.email).trim());
      if (action === "paste") {
        const r = await fetchJson(`https://haveibeenpwned.com/api/v3/pasteaccount/${acct}`, { headers: hibpHeaders(apiKey), timeoutMs: 20000 });
        if (r.status === 404) return { action, email: args.email, found: false, note: "No pastes found for this account" };
        if (r.status === 401 || r.status === 403) throw new Error(`HIBP rejected the API key (HTTP ${r.status})`);
        if (!r.ok) throw new Error(`HIBP returned HTTP ${r.status}: ${truncate(r.text, 200)}`);
        const pastes = Array.isArray(r.data) ? r.data : [];
        return { action, email: args.email, found: pastes.length > 0, paste_count: pastes.length, pastes: pastes.map((p) => ({ source: p.Source, id: p.Id, title: p.Title, date: p.Date, email_count: p.EmailCount })) };
      }
      const r = await fetchJson(`https://haveibeenpwned.com/api/v3/breachedaccount/${acct}?truncateResponse=${args.truncate_response === false ? "false" : "true"}`, { headers: hibpHeaders(apiKey), timeoutMs: 20000 });
      if (r.status === 404) return { action, email: args.email, pwned: false, breach_count: 0, note: "Email not found in any HIBP breach" };
      if (r.status === 401 || r.status === 403) throw new Error(`HIBP rejected the API key (HTTP ${r.status})`);
      if (r.status === 429) throw new Error("HIBP rate limit hit (HTTP 429) — retry after a few seconds");
      if (!r.ok) throw new Error(`HIBP returned HTTP ${r.status}: ${truncate(r.text, 200)}`);
      const breaches = Array.isArray(r.data) ? r.data : [];
      return {
        action,
        email: args.email,
        pwned: breaches.length > 0,
        breach_count: breaches.length,
        breaches: breaches.map((b) => (typeof b === "string" ? { name: b } : { name: b.Name, title: b.Title, domain: b.Domain, breach_date: b.BreachDate, pwn_count: b.PwnCount, data_classes: b.DataClasses, description: args.truncate_response === false ? truncate(String(b.Description || "").replace(/<[^>]+>/g, ""), 500) : undefined, verified: b.IsVerified, sensitive: b.IsSensitive })),
        severity: breaches.length ? "high" : "info",
        note: "Breach list from Have I Been Pwned v3. Use exposed data classes to prioritise rotations and phishing awareness.",
      };
    }
    if (action === "breaches") {
      const r = await fetchJson("https://haveibeenpwned.com/api/v3/breaches", { headers: hibpHeaders(apiKey), timeoutMs: 20000 });
      if (r.status === 401 || r.status === 403) throw new Error(`HIBP breaches endpoint requires an API key now (HTTP ${r.status}) — pass api_key in args or set a server-side HIBP_API_KEY`);
      if (!r.ok) throw new Error(`HIBP returned HTTP ${r.status}: ${truncate(r.text, 200)}`);
      const list = Array.isArray(r.data) ? r.data : [];
      return {
        action,
        breach_count: list.length,
        breaches: list.map((b) => ({ name: b.Name, title: b.Title, domain: b.Domain, breach_date: b.BreachDate, added_date: b.AddedDate, pwn_count: b.PwnCount, data_classes: b.DataClasses, verified: b.IsVerified, sensitive: b.IsSensitive })),
      };
    }
    throw new Error(`unknown action "${args.action}" — use password, account, breaches or paste`);
  },
});
