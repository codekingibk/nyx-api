import crypto from "node:crypto";
import dns from "node:dns/promises";
import { defineTool } from "../registry.js";
import { DEFAULT_UA, httpRequest, fetchJson } from "../lib/http.js";
import { errMessage, isIp } from "../lib/util.js";

const PROVIDERS = {
  "gmail.com": "Google Gmail", "googlemail.com": "Google Gmail",
  "outlook.com": "Microsoft Outlook/Hotmail", "hotmail.com": "Microsoft Outlook/Hotmail", "live.com": "Microsoft Outlook/Hotmail", "msn.com": "Microsoft Outlook/Hotmail",
  "yahoo.com": "Yahoo Mail", "ymail.com": "Yahoo Mail",
  "icloud.com": "Apple iCloud", "me.com": "Apple iCloud", "mac.com": "Apple iCloud",
  "protonmail.com": "Proton Mail", "proton.me": "Proton Mail", "pm.me": "Proton Mail",
  "aol.com": "AOL Mail", "zoho.com": "Zoho Mail", "yandex.com": "Yandex Mail", "yandex.ru": "Yandex Mail", "mail.ru": "Mail.ru", "gmx.com": "GMX", "gmx.net": "GMX", "fastmail.com": "Fastmail", "tutanota.com": "Tutanota", "tuta.io": "Tuta", "hey.com": "HEY", "mail.com": "Mail.com",
};

async function gravatarCheck(email) {
  const hash = crypto.createHash("md5").update(email.trim().toLowerCase()).digest("hex");
  const out = { hash, avatar_url: `https://www.gravatar.com/avatar/${hash}`, profile_url: `https://www.gravatar.com/${hash}.json` };
  try {
    const res = await httpRequest(`https://www.gravatar.com/avatar/${hash}?d=404`, { method: "HEAD", timeoutMs: 10000, followRedirects: true, maxBytes: 20000, headers: { "User-Agent": DEFAULT_UA } });
    out.avatar_exists = res.status === 200;
    out.avatar_status = res.status;
  } catch (e) {
    out.avatar_error = errMessage(e);
  }
  try {
    const r = await fetchJson(`https://www.gravatar.com/${hash}.json`, { timeoutMs: 12000, headers: { "User-Agent": DEFAULT_UA } });
    if (r.ok && r.data?.entry?.length) {
      const e = r.data.entry[0];
      out.profile_found = true;
      out.profile = {
        display_name: e.displayName, preferred_username: e.preferredUsername, profile_url: e.profileUrl,
        about_me: e.aboutMe, current_location: e.currentLocation, phone_numbers: e.phoneNumbers?.map((p) => p.value),
        accounts: (e.accounts || []).map((a) => ({ shortname: a.shortname, username: a.username, url: a.url, verified: a.verified })),
        urls: (e.urls || []).map((u) => ({ title: u.title, value: u.value })),
        emails: (e.emails || []).map((x) => ({ value: x.value, primary: x.primary })),
        name: e.name?.formatted, photos: (e.photos || []).map((p) => p.value).slice(0, 3),
      };
    } else {
      out.profile_found = false;
    }
  } catch (e) {
    out.profile_error = errMessage(e);
  }
  return out;
}

async function emailRep(email) {
  try {
    const r = await fetchJson(`https://emailrep.io/${encodeURIComponent(email)}`, { timeoutMs: 15000, headers: { "User-Agent": "nyx-agent/2.0", Accept: "application/json" } });
    if (r.status === 429) return { error: "emailrep.io rate limit exceeded (free tier ~10/day without key)" };
    if (r.status === 401) return { error: "emailrep.io requires an API key now (HTTP 401)" };
    if (!r.ok) return { error: `emailrep.io HTTP ${r.status}` };
    const d = r.data || {};
    return { reputation: d.reputation, suspicious: d.suspicious, references: d.references, blacklisted: d.details?.blacklisted, malicious_activity: d.details?.malicious_activity, credentials_leaked: d.details?.credentials_leaked, data_breach: d.details?.data_breach, first_seen: d.details?.first_seen, last_seen: d.details?.last_seen, domain_exists: d.details?.domain_exists, domain_reputation: d.details?.domain_reputation, new_domain: d.details?.new_domain, days_since_domain_creation: d.details?.days_since_domain_creation, suspicious_tld: d.details?.suspicious_tld, spam: d.details?.spam, free_provider: d.details?.free_provider, disposable: d.details?.disposable, deliverable: d.details?.deliverable, accept_all: d.details?.accept_all, valid_mx: d.details?.valid_mx, spoofable: d.details?.spoofable, spf_strict: d.details?.spf_strict, dmarc_enforced: d.details?.dmarc_enforced, profiles: d.details?.profiles, disabled: d.details?.disabled };
  } catch (e) {
    return { error: errMessage(e) };
  }
}

async function githubEmailSearch(email) {
  try {
    const r = await fetchJson(`https://api.github.com/search/users?q=${encodeURIComponent(email)}+in:email&per_page=10`, { timeoutMs: 15000, headers: { Accept: "application/vnd.github+json", "User-Agent": "nyx-agent/2.0" } });
    if (r.status === 422) return { results: [], note: "GitHub rejected the query (422)" };
    if (r.status === 403 || r.status === 429) return { error: "GitHub search rate limited without a token — retry later or use github_recon with a token" };
    if (!r.ok) return { error: `GitHub HTTP ${r.status}` };
    return { total: r.data?.total_count, users: (r.data?.items || []).slice(0, 10).map((u) => ({ login: u.login, id: u.id, url: u.html_url, type: u.type, avatar: u.avatar_url })) };
  } catch (e) {
    return { error: errMessage(e) };
  }
}

async function gitlabEmailSearch(email) {
  try {
    const r = await fetchJson(`https://gitlab.com/api/v4/users?search=${encodeURIComponent(email)}&per_page=10`, { timeoutMs: 15000, headers: { Accept: "application/json", "User-Agent": "nyx-agent/2.0" } });
    if (!r.ok) return { error: `GitLab HTTP ${r.status}` };
    const users = Array.isArray(r.data) ? r.data : [];
    return { count: users.length, users: users.slice(0, 10).map((u) => ({ id: u.id, username: u.username, name: u.name, state: u.state, url: u.web_url, avatar: u.avatar_url, bot: u.bot })) };
  } catch (e) {
    return { error: errMessage(e) };
  }
}

async function mxLookup(domain) {
  const out = { domain };
  try {
    const mx = await dns.resolveMx(domain);
    out.mx = mx.sort((a, b) => a.priority - b.priority).map((m) => ({ priority: m.priority, exchange: m.exchange }));
    out.provider_from_mx = guessMxProvider(out.mx.map((m) => m.exchange));
  } catch (e) {
    out.mx_error = e.code || e.message;
  }
  try { out.a = await dns.resolve4(domain); } catch { /* noop */ }
  return out;
}

function guessMxProvider(exchanges) {
  const s = exchanges.join(" ").toLowerCase();
  if (/google|gmail|aspmx\.l\.google/.test(s)) return "Google Workspace";
  if (/outlook|protection\.outlook|microsoft/.test(s)) return "Microsoft 365 / Exchange Online";
  if (/protonmail|proton\.ch/.test(s)) return "Proton Mail";
  if (/zoho/.test(s)) return "Zoho";
  if (/yandex/.test(s)) return "Yandex";
  if (/mail\.ru/.test(s)) return "Mail.ru";
  if (/securitygateway|barracuda/.test(s)) return "Barracuda";
  if (/pphosted|proofpoint/.test(s)) return "Proofpoint";
  if (/mimecast/.test(s)) return "Mimecast";
  if (/iphmx|cisco/.test(s)) return "Cisco Email Security";
  if (/amazonaws|awsapps|ses/.test(s)) return "Amazon SES/WorkMail";
  if (/cloudflare/.test(s)) return "Cloudflare Email Routing";
  return undefined;
}

/* ------------------------------ header analyzer --------------------------- */

function parseHeaders(raw) {
  const unfolded = String(raw || "").replace(/\r\n/g, "\n").replace(/\n[ \t]+/g, " ");
  const splitAt = unfolded.indexOf("\n\n");
  const head = splitAt >= 0 ? unfolded.slice(0, splitAt) : unfolded;
  const fields = [];
  for (const line of head.split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) fields.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() });
  }
  const get = (...names) => fields.filter((f) => names.some((n) => n.toLowerCase() === f.name.toLowerCase())).map((f) => f.value);
  const first = (...names) => get(...names)[0];
  return { fields, get, first };
}

function extractAddress(v) {
  const m = String(v || "").match(/<([^>]+)>/);
  return (m ? m[1] : String(v || "").trim()).toLowerCase();
}

function parseReceived(v) {
  const out = { raw: v };
  const from = v.match(/from\s+([^\s(]+)/i);
  if (from) out.from_host = from[1].replace(/[;()]/g, "");
  const by = v.match(/by\s+([^\s(]+)/i);
  if (by) out.by_host = by[1].replace(/[;()]/g, "");
  const withProto = v.match(/\bwith\s+([^\s;]+)/i);
  if (withProto) out.protocol = withProto[1];
  const ip = v.match(/\[([0-9a-f:.]+)\]/i);
  if (ip && isIp(ip[1])) out.ip = ip[1];
  if (!out.ip) {
    const ipp = v.match(/\((?:\S+\s+)?\[?([0-9a-f:.]+)\]?\)\s*;/i) || v.match(/\(([0-9a-f:.]+)\)/i);
    if (ipp && isIp(ipp[1])) out.ip = ipp[1];
  }
  const date = v.match(/;\s*(.+)$/);
  if (date) {
    const t = Date.parse(date[1]);
    if (Number.isFinite(t)) out.date_iso = new Date(t).toISOString();
    else out.date_raw = date[1].trim();
  }
  const forAddr = v.match(/for\s+<([^>]+)>/i);
  if (forAddr) out.for = forAddr[1];
  return out;
}

function analyzeAuthenticationResults(vals) {
  const spf = [], dkim = [], dmarc = [], arc = [];
  for (const v of vals) {
    for (const m of v.matchAll(/\bspf=(\w+)(?:\s*\(([^)]*)\))?/gi)) spf.push({ result: m[1].toLowerCase(), detail: m[2], raw: m[0] });
    for (const m of v.matchAll(/\bdkim=(\w+)(?:\s*\(([^)]*)\))?/gi)) dkim.push({ result: m[1].toLowerCase(), detail: m[2], raw: m[0] });
    for (const m of v.matchAll(/\bdmarc=(\w+)/gi)) dmarc.push({ result: m[1].toLowerCase() });
    for (const m of v.matchAll(/\barc=(\w+)/gi)) arc.push({ result: m[1].toLowerCase() });
  }
  return { spf, dkim, dmarc, arc, raw: vals };
}

function headerAnalyzer(raw) {
  const p = parseHeaders(raw);
  const fromRaw = p.first("From") || "";
  const from = extractAddress(fromRaw);
  const replyTo = p.first("Reply-To") ? extractAddress(p.first("Reply-To")) : undefined;
  const returnPath = p.first("Return-Path") ? extractAddress(p.first("Return-Path")) : undefined;
  const sender = p.first("Sender") ? extractAddress(p.first("Sender")) : undefined;
  const to = p.get("To").flatMap((v) => v.split(",").map((s) => extractAddress(s)).filter(Boolean));
  const cc = p.get("Cc").flatMap((v) => v.split(",").map((s) => extractAddress(s)).filter(Boolean));
  const subject = p.first("Subject");
  const messageId = p.first("Message-ID", "Message-Id");
  const dateRaw = p.first("Date");
  const dateMs = dateRaw ? Date.parse(dateRaw) : NaN;
  const received = p.get("Received").map(parseReceived);
  const auth = analyzeAuthenticationResults(p.get("Authentication-Results", "ARC-Authentication-Results", "Received-SPF"));
  const mailer = p.first("X-Mailer", "User-Agent", "X-MimeOLE", "X-MS-Has-Attach");
  const originatingIp = p.first("X-Originating-IP", "X-Sender-IP", "X-Client-IP", "X-Real-IP", "CF-Connecting-IP") || received[received.length - 1]?.ip;
  const listUnsubscribe = p.first("List-Unsubscribe");
  const spfHeader = p.get("Received-SPF")[0];
  const defects = [];
  const fromDomain = from.split("@")[1] || "";
  if (replyTo && replyTo !== from) defects.push({ severity: "medium", issue: `Reply-To (${replyTo}) differs from From (${from}) — replies redirect to a different address` });
  if (returnPath && returnPath !== from) defects.push({ severity: "low", issue: `Return-Path (${returnPath}) differs from From (${from}) — common for ESPs but also spoofing; check SPF alignment` });
  if (sender && sender !== from) defects.push({ severity: "medium", issue: `Sender (${sender}) differs from From (${from})` });
  const spfResult = auth.spf[0]?.result || (spfHeader ? spfHeader.match(/^(\w+)/)?.[1]?.toLowerCase() : undefined);
  const dkimResult = auth.dkim[0]?.result;
  const dmarcResult = auth.dmarc[0]?.result;
  if (spfResult && !["pass", "none", "neutral"].includes(spfResult)) defects.push({ severity: spfResult === "fail" || spfResult === "softfail" ? "high" : "medium", issue: `SPF result: ${spfResult} (${auth.spf[0]?.detail || spfHeader || ""})` });
  if (dkimResult && dkimResult !== "pass" && dkimResult !== "none") defects.push({ severity: "high", issue: `DKIM result: ${dkimResult}` });
  if (dmarcResult && dmarcResult !== "pass" && dmarcResult !== "none") defects.push({ severity: dmarcResult === "fail" ? "high" : "medium", issue: `DMARC result: ${dmarcResult}` });
  if (spfResult === "pass" && dmarcResult === "fail") defects.push({ severity: "high", issue: "SPF passes but DMARC fails — likely spoofed envelope/display-name or unaligned sender" });
  if (messageId && fromDomain) {
    const midDomain = messageId.match(/@([^>\s]+)/)?.[1]?.toLowerCase();
    if (midDomain && fromDomain && !midDomain.endsWith(fromDomain) && !fromDomain.endsWith(midDomain)) defects.push({ severity: "low", issue: `Message-ID domain (${midDomain}) does not match From domain (${fromDomain}) — common with mail relays/ESP, but notable when combined with auth failures` });
  }
  const looksFreeMailer = /php|phpmailer|swiftmailer|python|node|nodemailer|smtplib|java|jakarta|sendmail|postfix|exim/i.test(mailer || "");
  if (looksFreeMailer && /php|nodemailer|smtplib|python/i.test(mailer || "")) defects.push({ severity: "low", issue: `Mailer header indicates scripted sending: ${mailer}` });
  const hopDelays = [];
  const parsedHops = received.map((h) => (h.date_iso ? Date.parse(h.date_iso) : null));
  for (let i = 0; i < parsedHops.length - 1; i++) {
    if (parsedHops[i] != null && parsedHops[i + 1] != null) hopDelays.push({ seq: i + 1, delay_ms: parsedHops[i + 1] - parsedHops[i], from: received[i + 1].from_host || received[i + 1].by_host });
  }
  const sortedDates = parsedHops.filter((x) => x != null).sort((a, b) => a - b);
  if (sortedDates.length && Number.isFinite(dateMs)) {
    const diff = Math.abs(sortedDates[0] - dateMs);
    if (diff > 10 * 60 * 1000) defects.push({ severity: "low", issue: `Date header differs from first Received timestamp by ${Math.round(diff / 60000)} minutes` });
  }
  const domain = fromDomain;
  return {
    summary: {
      from, from_display: fromRaw.replace(/<[^>]+>/, "").replace(/"/g, "").trim(),
      reply_to: replyTo, return_path: returnPath, sender, to, cc, subject,
      message_id: messageId, date: dateRaw, date_iso: Number.isFinite(dateMs) ? new Date(dateMs).toISOString() : undefined,
      mailer, originating_ip: originatingIp, list_unsubscribe: listUnsubscribe,
      from_domain: domain || undefined,
    },
    authentication: { spf_result: spfResult, dkim_result: dkimResult, dmarc_result: dmarcResult, spf_detail: auth.spf[0]?.detail, received_spf: spfHeader, dkim_signatures: auth.dkim.length, raw_results: auth.raw },
    spoofing_indicators: defects,
    received_chain: received,
    hop_delays: hopDelays,
    header_count: p.fields.length,
    headers: Object.fromEntries(Object.entries(p.fields.reduce((acc, f) => { const k = f.name.toLowerCase(); (acc[k] = acc[k] || []).push(f.value); return acc; }, {})).map(([k, v]) => [k, v.length === 1 ? v[0] : v])),
  };
}

defineTool({
  id: "email_osint",
  label: "Email OSINT & header analyzer",
  group: "intel",
  brief: "Email footprint: Gravatar profile, MX/mail provider, GitHub/GitLab accounts, emailrep.io reputation, plus full raw email header forensics (SPF/DKIM/DMARC, hops, spoof indicators).",
  description:
    "Two modes. action=email (default): given an email address, computes MD5 Gravatar hash and checks avatar/profile (name, linked accounts, location, phone), resolves MX records and fingerprints the mail provider (Google Workspace, Microsoft 365, Proofpoint, etc.), searches GitHub and GitLab for accounts tied to the address, and queries emailrep.io for breach/reputation/disposable/spoofable details. action=headers: parses raw email headers (paste full header block) and extracts From/Reply-To/Return-Path/Sender alignment, SPF/DKIM/DMARC/ARC results from Authentication-Results, the Received chain with originating IPs and per-hop delays, Message-ID/domain alignment, mailer fingerprint, date inconsistencies and a list of spoofing indicators.",
  parameters: {
    type: "object",
    properties: {
      action: { type: "string", enum: ["email", "headers"], description: "email (address footprint) or headers (raw header analysis). Default email" },
      email: { type: "string", description: "Target email address (action=email)" },
      headers: { type: "string", description: "Raw email headers including Received/Authentication-Results lines (action=headers)" },
      include_breaches: { type: "boolean", description: "Also query emailrep (default true)" },
    },
  },
  timeoutMs: 60000,
  async execute(args) {
    const action = String(args.action || (args.headers ? "headers" : "email")).toLowerCase();
    if (action === "headers") {
      if (!args.headers || !String(args.headers).trim()) throw new Error("headers is required for action=headers");
      return { action, ...headerAnalyzer(args.headers) };
    }
    const email = String(args.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw new Error("a valid email address is required");
    const [local, domain] = email.split("@");
    const provider = PROVIDERS[domain];
    const freeProvider = !!provider;
    const mxPromise = mxLookup(domain);
    const gravatarPromise = gravatarCheck(email);
    const githubPromise = githubEmailSearch(email);
    const gitlabPromise = gitlabEmailSearch(email);
    const repPromise = args.include_breaches === false ? Promise.resolve({ skipped: true }) : emailRep(email);
    const [mx, gravatar, github, gitlab, reputation] = await Promise.all([mxPromise, gravatarPromise, githubPromise, gitlabPromise, repPromise]);
    const findings = [];
    if (gravatar.profile_found) findings.push({ severity: "info", issue: `Gravatar profile exists for ${email} (display name: ${gravatar.profile?.display_name || "n/a"}, linked accounts: ${(gravatar.profile?.accounts || []).length})` });
    else if (gravatar.avatar_exists) findings.push({ severity: "info", issue: "Gravatar avatar exists but no public profile JSON was returned" });
    if (github.users?.length) findings.push({ severity: "info", issue: `GitHub accounts linked to email: ${github.users.map((u) => u.login).join(", ")}` });
    if (gitlab.users?.length) findings.push({ severity: "info", issue: `GitLab accounts matching email: ${gitlab.users.map((u) => u.username).join(", ")}` });
    if (reputation?.data_breach || reputation?.credentials_leaked) findings.push({ severity: "high", issue: `emailrep.io: data_breach=${reputation.data_breach}, credentials_leaked=${reputation.credentials_leaked}` });
    if (reputation?.disposable) findings.push({ severity: "medium", issue: "emailrep.io: disposable email domain" });
    if (reputation?.suspicious) findings.push({ severity: "medium", issue: `emailrep.io: flagged suspicious (reputation=${reputation.reputation})` });
    return {
      action: "email",
      email,
      local_part: local,
      domain,
      email_pattern_guess: `${local}@${domain}`,
      provider: provider || mx.provider_from_mx || "custom/unknown",
      free_provider: freeProvider,
      mx: mx.mx,
      mx_error: mx.mx_error,
      gravatar,
      github,
      gitlab,
      emailrep: reputation,
      findings,
      note: "Gravatar works by MD5(email); GitHub/GitLab searches can be rate-limited unauthenticated; emailrep.io free tier is limited per IP.",
    };
  },
});
