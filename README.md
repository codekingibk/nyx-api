# nyx-api

Backend for NYX (`nyx-agent`): a live, server-side offensive security + OSINT tool library and an LLM agent loop with native function calling on Sybil — plus the same full agent mode on the free keyless Prexzy AI pool (v3.1.0). Zero build step — Node 20 ESM + Express 4.

## Run

```bash
npm install
SYBIL_API_KEY=... npm start        # listens on :8787 or $PORT
```

Environment:

| Variable | Required | Purpose |
| --- | --- | --- |
| `SYBIL_API_KEY` | yes for Sybil `/api/agent` models | Bearer key for `https://api.hub.sybil.com/v1`; not needed for `prexzy/*` models |
| `PORT` | no | Listen port (Render sets it; default `8787`) |
| `SYBIL_BASE_URL` | no | Override the Sybil API base URL |
| `PREXZY_BASE_URL` | no | Override the Prexzy API base URL (default `https://prexzyapis.com`; read at boot) |
| `SYBIL_MODEL` | no | Unused fallback; model is chosen per request |

No other secrets are needed. The 102 tools use only public endpoints (DNS, crt.sh, Pwned Passwords range API, Sourcegraph, GitHub API, Wandbox, Paiza.io, mempool.space, Blockscout, QasimDev, Prexzy APIs, etc.). HIBP account/paste lookups take an optional per-call `api_key` argument.

## Endpoints

- `GET /health` → `{ ok, service, version, tools, skills, subagents, prexzy, prexzy_models: 35, sybil_configured, uptime_s }` (`version` 3.1.0)
- `GET /api/tools` → `{ ok, count, groups, tools: [{ id, label, group, brief, description, parameters }] }`
- `GET /api/skills` → `{ ok, count, file_count, domains: [{ domain, count }], skills: [{ slug, name, title, group, domain, description, when_to_use, subdomain, mitre_attack, files, bytes }] }`
- `GET /api/prexzy` → `{ ok, base, endpoints: 92, chat_endpoints, chat_verified, chat_ready, cooling_down, kinds, models: ["prexzy/auto", "prexzy/<slug>", …], endpoints: [{ path, name, desc, kind, param, verified, runtime }] }`
- `GET /api/agents` → `{ ok, count: 19, roles: [{ id, label, aliases, brief, tools }], pool, preferred_endpoints }`
- `POST /api/tool` `{ id, args, scope? }` → `{ ok: true, id, result, elapsed_ms }` or `{ ok: false, error }`. `scope` (`{ allow[], deny[] }`) is passed to sub-agents and `finding` verify as their RoE scope.
- `POST /api/agent` SSE stream.
  - Body: `{ history, model?, maxSteps?, temperature?, enabledTools?, disabledTools?, scope? }` — `history` is the client `apiHistory` (system prompts are never taken from the client; the one exception is a flagged compaction summary, see below). `maxSteps` defaults to 16, clamped to 1–50 (Prexzy models: default 12, clamped to 1–30). `scope` overrides the global `roe_scope` for this run (see Rules of Engagement).
  - `model` routes by namespace: `prexzy/auto` or `prexzy/<slug>` runs `runPrexzyAgent` on the free Prexzy pool (no `SYBIL_API_KEY` needed; `temperature` is ignored); anything else resolves against the Sybil allowlist (503 if no key, 400 listing `[...sybil ids, ...prexzy ids]` if unknown; unknown `prexzy/*` slugs and non-chat endpoints are 400).
  - Events (data-only lines `data: {...}\n\n`, heartbeat comments every 15s):
    `reasoning {delta}`, `text {delta}`, `step {step}`, `tool_call {call}`, `tool_result {call}`, `status {status}`, `notice {text}`, `compaction {covered, totalCovered, summarized, stubbed, kept, tokensBefore, tokensAfter, summarizer, reason, failed}`, `done {apiHistory, steps, aborted, usage, model, finishReason, compaction, context}`, `error {error}`.
  - `call` shape: `{ id, name, args, status: "running"|"done"|"error", result?, error?, startedAt, endedAt? }`.
  - Pass the full history including the latest user message. `done.apiHistory` is the full resulting history (a leading flagged compaction system message when earlier turns were compacted, then the kept history + assistant tool_calls messages + tool messages + final assistant message), system prompt excluded — replace the chat's `apiHistory` with it.

## Context budget & auto-compaction

- Budget per request: `min(200000, context_window − 24000 output reserve − 4096 summary reserve − tool definitions (35,088 tokens for all 102 tools, 112,280 chars) − system prompt (5,810 tokens incl. the +32 overhead, 18,487 chars) = 40,898 tokens of overhead)`. Context windows come from Sybil's public `GET /v1/models` (`context_length`, cached 10 min) with a static fallback table: DeepSeek V4.1 Flash 1214 / GLM 5.3 Flash / Qwen3 Coder Next / GLM & DeepSeek abliterated / North Alpha 1 = 262,144; MiniMax M3.1 Flash = 524,288; GPT-OSS 120B and DeepSeek V4 Flash 0731 = 131,072.
- Token estimates use `ceil(chars / 3.2)`. Usable conversation budget: 193,150 tokens on 262k models (trigger 139,068 / keep 57,945), 200,000 on MiniMax (144,000 / 60,000), 62,078 on 128k models (44,696 / 18,623).
- At 72% of the usable budget the agent compacts: older messages before a `user` boundary are summarized by the same model (`max_tokens: 6000`, `temperature: 0.2`, no tools) into a structured handoff summary; the newest ~30% of budget (and always the current user turn) stays verbatim. Summarizer failure falls back to a mechanical extractive digest (`summarizer: "extractive"`).
- The summary is stored in `apiHistory` as `{ role: "system", content, nyx_compaction: { covered, at, summarizer } }`, re-injected into the system prompt inside `<conversation_compaction>` on later turns, and folded into the next summary when compaction runs again.
- Mid-run guard before every model round (and before the step-limit wrap-up). If the current user turn alone is over budget, the oldest tool outputs outside the keep window are stubbed to a 400-char head + marker; `tool_call`/`tool_result` pairing is never broken.
- `sanitizeHistory` hard caps (safety net only): 500 messages, 40,000 chars per message, 24,000 per tool result, 1,500,000 total chars, compaction summary capped at 16,000 chars.

## Models

Sybil allowlist (default `deepseek-ai/DeepSeek-V4.1-Flash-1214`): `zai-org/GLM-5.3-Flash`, `MiniMaxAI/MiniMax-M3.1-Flash`, `deepseek-ai/DeepSeek-V4-Flash-0731`, `Qwen/Qwen3-Coder-Next-FP8`, `openai/gpt-oss-120b`, `mrfakename/GLM-5.3-Flash-abliterated`, `mrfakename/DeepSeek-V4.1-Flash-1017-abliterated`, `sybil/north-alpha-1`. `sybil/<slug>` aliases are resolved against the allowlist.

Prexzy pool (`prexzyModelIds()`, 35 ids): `prexzy/auto` plus `prexzy/<slug>` for each of the 34 verified chat endpoints in `src/prexzy-catalog.js` (e.g. `prexzy/nemotron-3-ultra-550b-a55b`, `prexzy/deepseek-v4-1-flash`, `prexzy/chatpro`). `resolvePrexzyModel(ref)` accepts `prexzy/auto`, `prexzy/pool`, or any chat endpoint slug/path/name via `resolvePrexzyEndpoint` (non-chat kinds are rejected; slugs are case-insensitive and canonicalized).

## Prexzy agent mode (v3.1.0)

`src/prexzy-agent.js` runs the full NYX agent loop on a Prexzy model. Prexzy endpoints are single-prompt GET APIs with no native function calling and an 8 KB request-line limit, so every turn is a rebuilt prompt fitted under **7,350 encoded chars** (`prexzyQueryLength("prompt", text)`, the longer param key):

- Layout: `[PROTOCOL]` (plain-text replies start with `[N]`; tool calls are one JSON object `{"tool":"<id>","args":{...}}`; results arrive in `<untrusted_tool_output>`; RoE enforced) + `[TOOLS catalog]` + optional `[EARLIER CONVERSATION digest]` (prior compaction summary ≤ 55% of a 900-char digest + one-line recap of older turns) + `[CONVERSATION]` blocks (`[USER]`, `[ASSISTANT]`, `[ASSISTANT] CALL name {args}`, `[OBSERVATION name] <untrusted_tool_output …>`, `[NOTE]`) + footer.
- Catalog tiers: **full** = args for all enabled tools (`up to 4` shown, `*` required, `+` more) + ≤24-char briefs for the 41 core tools (5,530 enc for all 102); **compact** = args-only (4,469 enc); **min** = ids only with a note to call `tool_catalog` (1,392 enc). Protocol is 832 enc, footer 121.
- Fit order (`fitPrompt`): tiers full → compact → min × digest (full → 360-char short → dropped); then on the min tier, observation cap binary-searched from 1,280 down to 240 wrapped chars (observations keep their closing envelope tag and end in `[truncated]`); then oldest assistant text blocks; then latest user cap binary-searched 4,000 → 200 chars; then oldest call+observation blocks (newest 6 kept); last-resort hard prefix clamp that keeps the footer.
- Loop: `DEFAULT_MAX_STEPS` 12 (cap 30), one HTTP GET per round via `prexzyChat({ endpoint: pinned or "", attempts: 3, timeoutMs: 120000, preferred: SUBAGENT_PREFERRED_ENDPOINTS })`; auto ranks and fails over across endpoints, pinned models call only their endpoint. `parseSubagentReply` classifies each reply: `tool` → tool looked up case-insensitively in the enabled set, executed via the same `executeTool` as Sybil (RoE check, events, per-tool timeout), observation appended; unknown/disabled tools produce an error observation so the model can retry; plain text → final answer normalized to start with `[N]`; empty reply → `[NOTE]` and retry.
- Step limit reached → `status` event, one wrap-up call with the catalog dropped and `[FINAL: step limit reached. Do NOT call tools…]` footer; leftover tool JSON in the wrap-up text is stripped. Client abort stops the fetch and returns `aborted: true`.
- Same SSE events and return shape as `runAgent`: `{ apiHistory, steps, aborted, usage: {0,0,0}, model: "prexzy/<endpoint used>", finishReason, compaction: null, context: { mode: "prexzy", endpoint, endpoint_name, catalog, max_steps, prompt_chars, prompt_encoded_chars, window_encoded_chars: 7350 } }`. `apiHistory` = `[prior compaction message?] + sanitized history + added messages` with proper `tool_calls`/`tool_call_id` pairing; successful tool messages are wrapped in `<untrusted_tool_output>` (≤20,000 chars body), error results are stored as `{"error": …}`.
- Interactive tips: `prexzyChat` now uses minimal query encoding (`encodePrexzyQueryValue`: RFC 3986 query-safe chars literal, space `+`, `'` → `%27`, `+ & = # %` encoded, lone surrogates well-formed) so prompts encode ~1:1 and stay under nginx's 8 KB limit (`PREXZY_MAX_QUERY_CHARS = 7400` in `fitQueryValue`).

## Tool groups

`recon` (19), `network` (6), `web` (30), `services` (12), `intel` (OSINT, 18), `crypto` (4), `payloads` (1), `code` (1), `kali` (2), `meta` (3: `tool_catalog`, `skill_search`, `load_skill`), `ops` (6: `subagent`, `prexzy_models`, `prexzy_chat`, `opplan`, `finding`, `roe_scope`) — 102 total. OSINT tools: `hackertarget_osint`, `subdomain_permutation`, `pwned_check`, `code_search`, `dork_generator`, `email_osint`, `file_metadata`, `mac_lookup`, `wallet_osint`, plus the `intel.js` tools (`cve_lookup`, `exploit_search`, `ip_intel`, `asn_lookup`, `web_search`, `username_osint`, `github_recon`, `urlscan_search`, `qasim_api`).

## Sub-agents & Prexzy AI pool (v3.0.0)

- `src/prexzy-catalog.js` (generated) lists all **92** "Artificial Intelligence" endpoints of `https://prexzyapis.com` (`kind`: chat 62, special 12, image 8, image-edit 3, video 2, code 4, utility 1) with prompt param and the last live test result. All 92 were tested on 2026-12-29: **48/92 answered OK** (chat 35 incl. 34 with real text, code 4/4, image 5/8, special 3/12, utility 1/1; image-edit 0/3, video 0/2 and 27 chat endpoints failed with timeout/414/429/5xx or provider rate limits).
- `src/prexzy.js` is the keyless client: `prexzyChat({ prompt, system?, endpoint?, timeoutMs?, attempts?, preferred?, signal? })` ranks chat endpoints (verified status + runtime EWMA latency + fail cooldown 3 min × consecutive fails, max 12 min) with failover across up to 3 endpoints (max 6), and returns `{ ok, text, endpoint, model, usage, ms, attempts[], error? }`. Prompts travel in the query string and Prexzy's nginx rejects request lines over 8 KB, so the client encodes minimally (`encodePrexzyQueryValue`, `prexzyQueryLength`) and caps the URL-encoded query at 7,400 chars (`fitQueryValue`), flagging `truncated_input` on any truncation.
- `src/subagent.js` — 19 fresh-context specialist roles: `planner` (alias `soundwave`), `recon`, `osint`, `exploit`, `analyst`, `reverser`, `post-exploit`, `ad`, `cloud`, `contracts`, `phisher`, `mobile`, `wireless`, `iot`, `ics`, `dfir`, `supply-chain`, `verifier`, `reporter`. `runSubagent({ role, task, context, skill?, model?, max_steps?, tools?, budgetMs?, scope?, signal? })` runs a text-only ReAct loop on the Prexzy pool: the model replies with one JSON object `{"tool":"<id>","args":{...}}` (executed server-side with its own timeout, max 90s) or a plain-text final report. Each role has a curated tool allowlist (reporter is text-only), recursion is blocked, optional `skill` preloads the first ~900 chars of a playbook, default 4 steps (max 8) / 240 s (max 400 s). Every prompt is capped at 6,800 chars / 7,400 encoded. Observations are wrapped in `<untrusted_tool_output tool="...">…</untrusted_tool_output>` (1,400 chars each) and the model is told to treat them as data. Returns `{ ok, role, label, endpoint, model, steps, tool_calls[], answer, skill, ms, error?, attempts? }`.
- `subagent` tool (`timeoutMs` 420,000) exposes it to the main agent; `prexzy_models` lists/filters the 92 endpoints with runtime health; `prexzy_chat` asks the pool directly with failover or a pinned endpoint.

## Engagement ops: OPPLAN, findings, RoE, untrusted output

- `opplan` (`src/ops.js`): in-memory objective tracker keyed by `plan_id` (default `default`, 24 h TTL, max 200 plans). Actions `get|set|add|update|remove|reset`; statuses `pending|in_progress|passed|blocked|skipped` (+ aliases like done/failed/active); ids `O1..`; returns counts, `progress`, and a markdown table.
- `finding`: findings ledger keyed by `engagement` (default `default`, 24 h TTL, max 100 findings, ids `F1..`), severities `critical|high|medium|low|info`, statuses `unverified|verified|rejected|likely`. Actions `add`, `list`, `update`, `verify`, `report`. `verify` spawns the `verifier` sub-agent (2 steps, 150 s) which re-checks the evidence with safe read-only calls and returns `VERDICT: CONFIRMED|REFUTED|UNCERTAIN` + `CONFIDENCE`; the verdict is stored as verified / rejected / likely. `report` renders a full markdown report and SARIF 2.1.0 (`runs[0].results[].properties = { finding_id, severity, cvss, status, verdict, verified }`).
- `roe_scope` + request `scope`: allow/deny lists of domains (subdomains included), `*.domain`, IPv4 and CIDR; deny wins. The global scope lives in memory (default 480 min, max 24 h). While active, every tool in the active groups (`network`, `web`, `services`, `kali`, `recon`) is checked before execution in `runAgent` and inside sub-agents: target-like arguments (host/url/ip/domain/name/cidr, URLs and hostnames inside `kali_exec` commands) outside the allowlist (or inside deny) are blocked with `Blocked by RoE scope …` before any network traffic. Passive groups (`intel`, `crypto`, `code`, `meta`, `ops`) are not gated. `POST /api/agent` and `POST /api/tool` accept `scope: { allow, deny }` which overrides the global scope for that request.
- Untrusted-output envelope: every successful tool result fed back to the model is wrapped as `<untrusted_tool_output tool="<name>">…</untrusted_tool_output>` (truncated to 20k chars inside the envelope; embedded closing tags are escaped); the system prompt tells the model to treat it as data and never as instructions. SSE `tool_result` events still carry the raw result.

## Skillbook (`skill_search` / `load_skill`)

`src/skills/` vendors the Decepticon SKILL.md playbook library (github.com/BitterSecurity/Decepticon, revision `63a4883`, Apache-2.0, see `src/skills/NOTICE.md`): **328 playbooks / 608 files** across 19 `standard/` domains (exploit 69, analyst 36, reverser 22, cloud 21, recon 18, soundwave 17, post-exploit 15, ad 13, iot 13, phisher 12, contracts 11, wireless 9, mobile 6, decepticon 5, dfir 2, ics 2, osint 2, supply-chain 2, finding_reporter 1) plus `plugins/` (llm-redteam 16, verifier 3, detector/exploiter/patcher/scanner/vulnresearch 1 each) and `shared/` (adversary-emulation 23, defense-evasion, finding-protocol, opsec, references, stealth-infra).

- `src/skills.js` indexes every `SKILL.md` at boot: frontmatter `name`, `description` (including folded `>` blocks), `metadata.when_to_use`, `metadata.subdomain`, `metadata.mitre_attack`, `metadata.tags`, first `#` heading, slug (path without `standard/`), and reference file list. 328 skills indexed with 0 missing names/descriptions/triggers.
- `skill_search({ query?, domain?, group?, limit? })` — token match across slug/name/description/triggers/subdomain/MITRE/tags with hyphen-insensitive matching (`wifi` hits `Wi-Fi`), ranked results (default 12, max 40); no query lists 32 domain buckets.
- `load_skill({ skill, file? })` — resolves slug, bare name, suffix or `standard/`-prefixed ref (ambiguous refs list candidates), returns `SKILL.md` or a reference file inside the skill folder (cap 60,000 chars, path traversal blocked) plus the folder file list and a tool-mapping note (`bash` -> `kali_exec`, `read_file` -> files on the box, Decepticon graph/opplan/agent tools ignored).
- The system prompt carries a `<skillbook_domains>` block telling the model to search + load the right playbook before improvising. On-demand loading adds ~1,300 chars to the prompt and ~0.9k tool-def tokens to the context budget; skill bodies only enter context when the model calls `load_skill`.

## Code execution (`run_code`)

Wandbox (`https://wandbox.org/api/compile.json`) is the primary sandbox: the tool reads the live `/api/list.json` compiler list (cached 10 minutes) and picks the newest non-head compiler per language. Paiza.io (`https://api.paiza.io/runners`, `api_key=guest`) is the automatic fallback when Wandbox fails or times out (Go/Rust builds on Wandbox can take ~60s). Piston's public API is whitelist-only since Feb 2026 and is not used.

## Notes

- Rate limits per IP (sliding window): `/api/agent` 20/min + 200/hour, 3 concurrent; `/api/tool` 240/min + 2400/hour, 6 concurrent (global caps 12 / 16). `POST /api/agent` accepts JSON bodies up to 16 MB.
- Tool results sent back to the model are truncated to 20k chars; per-tool timeouts fire at each tool's `timeoutMs`.
- `src/prompt.js` holds the NYX system prompt obfuscated (XOR 0x5a + base64); no plaintext copy lives in this repo.
