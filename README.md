# nyx-api

Backend for NYX (`nyx-agent`): a live, server-side offensive security + OSINT tool library and a Sybil-hosted LLM agent loop with native function calling. Zero build step — Node 20 ESM + Express 4.

## Run

```bash
npm install
SYBIL_API_KEY=... npm start        # listens on :8787 or $PORT
```

Environment:

| Variable | Required | Purpose |
| --- | --- | --- |
| `SYBIL_API_KEY` | yes (for `/api/agent`) | Bearer key for `https://api.hub.sybil.com/v1` |
| `PORT` | no | Listen port (Render sets it; default `8787`) |
| `SYBIL_BASE_URL` | no | Override the Sybil API base URL |
| `SYBIL_MODEL` | no | Unused fallback; model is chosen per request |

No other secrets are needed. The 96 tools use only public endpoints (DNS, crt.sh, Pwned Passwords range API, Sourcegraph, GitHub API, Wandbox, Paiza.io, mempool.space, Blockscout, QasimDev, etc.). HIBP account/paste lookups take an optional per-call `api_key` argument.

## Endpoints

- `GET /health` → `{ ok, service, version, tools, skills, sybil_configured, uptime_s }`
- `GET /api/tools` → `{ ok, count, groups, tools: [{ id, label, group, brief, description, parameters }] }`
- `GET /api/skills` → `{ ok, count, file_count, domains: [{ domain, count }], skills: [{ slug, name, title, group, domain, description, when_to_use, subdomain, mitre_attack, files, bytes }] }`
- `POST /api/tool` `{ id, args }` → `{ ok: true, id, result, elapsed_ms }` or `{ ok: false, error }`
- `POST /api/agent` SSE stream.
  - Body: `{ history, model?, maxSteps?, temperature?, enabledTools?, disabledTools? }` — `history` is the client `apiHistory` (system prompts are never taken from the client; the one exception is a flagged compaction summary, see below). `maxSteps` defaults to 16, clamped to 1–50.
  - Events (data-only lines `data: {...}\n\n`, heartbeat comments every 15s):
    `reasoning {delta}`, `text {delta}`, `step {step}`, `tool_call {call}`, `tool_result {call}`, `status {status}`, `notice {text}`, `compaction {covered, totalCovered, summarized, stubbed, kept, tokensBefore, tokensAfter, summarizer, reason, failed}`, `done {apiHistory, steps, aborted, usage, model, finishReason, compaction, context}`, `error {error}`.
  - `call` shape: `{ id, name, args, status: "running"|"done"|"error", result?, error?, startedAt, endedAt? }`.
  - Pass the full history including the latest user message. `done.apiHistory` is the full resulting history (a leading flagged compaction system message when earlier turns were compacted, then the kept history + assistant tool_calls messages + tool messages + final assistant message), system prompt excluded — replace the chat's `apiHistory` with it.

## Context budget & auto-compaction

- Budget per request: `min(200000, context_window − 24000 output reserve − 4096 summary reserve − tool definitions (31,315 tokens for all 96 tools, 100,208 chars) − system prompt (4,988 tokens incl. the +32 overhead, 15,857 chars) = 36,303 tokens of overhead)`. Context windows come from Sybil's public `GET /v1/models` (`context_length`, cached 10 min) with a static fallback table: DeepSeek V4.1 Flash 1214 / GLM 5.3 Flash / Qwen3 Coder Next / GLM & DeepSeek abliterated / North Alpha 1 = 262,144; MiniMax M3.1 Flash = 524,288; GPT-OSS 120B and DeepSeek V4 Flash 0731 = 131,072.
- Token estimates use `ceil(chars / 3.2)`. Usable conversation budget: 197,745 tokens on 262k models (trigger 142,376 / keep 59,323), 200,000 on MiniMax (144,000 / 60,000), 66,673 on 128k models (48,004 / 20,001).
- At 72% of the usable budget the agent compacts: older messages before a `user` boundary are summarized by the same model (`max_tokens: 6000`, `temperature: 0.2`, no tools) into a structured handoff summary; the newest ~30% of budget (and always the current user turn) stays verbatim. Summarizer failure falls back to a mechanical extractive digest (`summarizer: "extractive"`).
- The summary is stored in `apiHistory` as `{ role: "system", content, nyx_compaction: { covered, at, summarizer } }`, re-injected into the system prompt inside `<conversation_compaction>` on later turns, and folded into the next summary when compaction runs again.
- Mid-run guard before every model round (and before the step-limit wrap-up). If the current user turn alone is over budget, the oldest tool outputs outside the keep window are stubbed to a 400-char head + marker; `tool_call`/`tool_result` pairing is never broken.
- `sanitizeHistory` hard caps (safety net only): 500 messages, 40,000 chars per message, 24,000 per tool result, 1,500,000 total chars, compaction summary capped at 16,000 chars.

## Models (Sybil allowlist)

Default `deepseek-ai/DeepSeek-V4.1-Flash-1214`; also `zai-org/GLM-5.3-Flash`, `MiniMaxAI/MiniMax-M3.1-Flash`, `deepseek-ai/DeepSeek-V4-Flash-0731`, `Qwen/Qwen3-Coder-Next-FP8`, `openai/gpt-oss-120b`, `mrfakename/GLM-5.3-Flash-abliterated`, `mrfakename/DeepSeek-V4.1-Flash-1017-abliterated`, `sybil/north-alpha-1`. `sybil/<slug>` aliases are resolved against the allowlist.

## Tool groups

`recon` (19), `network` (6), `web` (30), `services` (12), `intel` (OSINT, 18), `crypto` (4), `payloads` (1), `code` (1), `kali` (2), `meta` (3: `tool_catalog`, `skill_search`, `load_skill`) — 96 total. OSINT tools: `hackertarget_osint`, `subdomain_permutation`, `pwned_check`, `code_search`, `dork_generator`, `email_osint`, `file_metadata`, `mac_lookup`, `wallet_osint`, plus the `intel.js` tools (`cve_lookup`, `exploit_search`, `ip_intel`, `asn_lookup`, `web_search`, `username_osint`, `github_recon`, `urlscan_search`, `qasim_api`).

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
