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

No other secrets are needed. The 92 tools use only public endpoints (DNS, crt.sh, Pwned Passwords range API, Sourcegraph, GitHub API, Wandbox, Paiza.io, mempool.space, Blockscout, QasimDev, etc.). HIBP account/paste lookups take an optional per-call `api_key` argument.

## Endpoints

- `GET /health` → `{ ok, service, version, tools, sybil_configured, uptime_s }`
- `GET /api/tools` → `{ ok, count, groups, tools: [{ id, label, group, brief, description, parameters }] }`
- `POST /api/tool` `{ id, args }` → `{ ok: true, id, result, elapsed_ms }` or `{ ok: false, error }`
- `POST /api/agent` SSE stream.
  - Body: `{ history, model?, maxSteps?, temperature?, enabledTools?, disabledTools? }` — `history` is the client `apiHistory` (no system message needed; system messages are stripped).
  - Events (data-only lines `data: {...}\n\n`, heartbeat comments every 15s):
    `reasoning {delta}`, `text {delta}`, `step {step}`, `tool_call {call}`, `tool_result {call}`, `status {status}`, `notice {text}`, `done {apiHistory, steps, aborted, usage, model, finishReason}`, `error {error}`.
  - `call` shape: `{ id, name, args, status: "running"|"done"|"error", result?, error?, startedAt, endedAt? }`.
  - Pass the full history including the latest user message. `done.apiHistory` is the full resulting history (sanitized incoming history + assistant tool_calls messages + tool messages + final assistant message), system prompt excluded — replace the chat's `apiHistory` with it.

## Models (Sybil allowlist)

Default `deepseek-ai/DeepSeek-V4.1-Flash-1214`; also `zai-org/GLM-5.3-Flash`, `MiniMaxAI/MiniMax-M3.1-Flash`, `deepseek-ai/DeepSeek-V4-Flash-0731`, `Qwen/Qwen3-Coder-Next-FP8`, `openai/gpt-oss-120b`, `mrfakename/GLM-5.3-Flash-abliterated`, `mrfakename/DeepSeek-V4.1-Flash-1017-abliterated`, `sybil/north-alpha-1`. `sybil/<slug>` aliases are resolved against the allowlist.

## Tool groups

`recon` (19), `network` (6), `web` (30), `services` (12), `intel` (OSINT, 18), `crypto` (4), `payloads` (1), `code` (1), `meta` (1) — 92 total. OSINT tools: `hackertarget_osint`, `subdomain_permutation`, `pwned_check`, `code_search`, `dork_generator`, `email_osint`, `file_metadata`, `mac_lookup`, `wallet_osint`, plus the existing `intel.js` tools (`cve_lookup`, `exploit_search`, `ip_intel`, `asn_lookup`, `web_search`, `username_osint`, `github_recon`, `urlscan_search`, `qasim_api`).

## Code execution (`run_code`)

Wandbox (`https://wandbox.org/api/compile.json`) is the primary sandbox: the tool reads the live `/api/list.json` compiler list (cached 10 minutes) and picks the newest non-head compiler per language. Paiza.io (`https://api.paiza.io/runners`, `api_key=guest`) is the automatic fallback when Wandbox fails or times out (Go/Rust builds on Wandbox can take ~60s). Piston's public API is whitelist-only since Feb 2026 and is not used.

## Notes

- Rate limits per IP (sliding window): `/api/agent` 20/min + 200/hour, 3 concurrent; `/api/tool` 240/min + 2400/hour, 6 concurrent (global caps 12 / 16).
- Tool results sent back to the model are truncated to 20k chars; per-tool timeouts fire at each tool's `timeoutMs`.
- `src/prompt.js` holds the NYX system prompt obfuscated (XOR 0x5a + base64); no plaintext copy lives in this repo.
