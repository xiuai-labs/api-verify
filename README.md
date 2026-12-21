# `@xiuai/api-verify`

**English** | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [Русский](./README.ru.md)

Open-source, zero-dependency, MIT-licensed multi-layer LLM API authenticity verification engine, CLI, real Claude Code transparent probe runner, and stateless anti-SSRF CORS proxy + attestation KV worker.

- Package: `@xiuai/api-verify` (`v1.0.1`, Node.js `>=20.0.0`, prebuilt ESM)
- Repository: `https://github.com/xiuai-labs/api-verify`
- Homepage / Live web center: `https://xiu.ai/verify`
- Issues: `https://github.com/xiuai-labs/api-verify/issues`

Designed to verify native protocol pass-through, cryptographic signatures, tokenizer lineage, open-source behavioral fingerprints, and flagship anti-downgrade sanity bounds—without relying on provider self-claims or subjective leaderboards.

## Four Verification Layers

1. **Layer 1 · Protocol & Cryptographic Fidelity**
   - Uses realistic multi-sentence engineering payloads (never one-word `hi` / `ping` / `reply with exactly` probes).
   - **Claude Dual-Track Verification**:
     - **Real Claude Code CLI Track (`--via-claude-code`)**: Runs the official `claude -p` executable (`--effort high` with automatic fallback) through a local `127.0.0.1` zero-modification transparent proxy (never forging headers, never stripping system prompts or tools) to verify live `signature_delta` / `redacted_thinking`, `returnedModel`, SSE timing, and flagship reasoning under real 1× Claude Code routing. Bare-prompt tokenizer (L2) and Dubias fingerprint (L3) checks are skipped by default because Claude Code injects its official ~22K built-in system prompt and tool definitions, and are covered independently by the Standard API track (pass `--layers 3` to explicitly opt into L3 on the CC track).
     - **Standard API Track (`/v1/messages`, `stream: true`)**: Verifies live multi-turn thinking continuation with verbatim `thinking` / `signature_delta` / `redacted_thinking` replay, Prompt Cache write-to-read transition (`tools` + ≥1,200-token stable prefix, reconciled via `input + cache_creation + cache_read`), and S1 differential token accounting. Automatically adapts sampling and thinking parameters for strict models and falls back cleanly on older tiers.
   - **Gemini Native (`/v1beta/models/{model}:generateContent` & `:streamGenerateContent?alt=sse`)**: `responseId` Base64URL uint32 LE Unix timestamp decoding, consecutive dynamic `thoughtSignature` check + verbatim replay (gracefully skipped on Flash-Lite tiers without thinking blocks), strict `responseJsonSchema` validation (zero Markdown fences), unlisted-model HTTP 404 routing check, and deterministic `usageMetadata.promptTokenCount` differential accounting.
   - **OpenAI Native (`/v1/responses` & `/v1/chat/completions`, `stream: true`)**: Native Responses event-stream lifecycle check, SSE arrival jitter & anti-buffering analysis (TTFT, P50/P95 chunk intervals, burst ratio), usage completeness, and canary echo integrity.
   - **Resilience & Circuit Breaker**: Exponential backoff retries for transient `HTTP 429 / 503` (up to 3×) and `HTTP 502` (up to 2×). Stops immediately with 0 retries upon `X-Xiu-Ban-Scope`, `HTTP 400` policy/client-restriction rejections, or Claude `HTTP 403` client-type restriction responses.

2. **Layer 2 · Tokenizer Lineage & Zero-Injection Accounting**
   - Defaults across all providers (Claude, GPT, Gemini) to reusing Layer 1 natural-passage S1 differential token accounting—zero high-frequency short `max_tokens: 5` probe bursts during daily attestation or default browser runs.
   - Integrates the unmodified **Ikaleio/dubias** 62-class Bayesian EC² tokenizer probe bank (`tokenizer_bank.json`) as an opt-in deep check (`--with-ec2` in CLI/cron or Advanced Options in the UI, enforcing `max_tokens >= 16` with serial throttling on Claude). Real Claude Code CLI track skips raw-prompt tokenizer probing and defers it to the Standard API track.

3. **Layer 3 · Numeric Fingerprint Attribution + Open-Set Rejection**
   - Runs the unmodified **Ikaleio/dubias** 84-model detector (`shared_detector.bin`, SHA-256 verified at load time) with 751-dim features, WASM v2 top-4 shortlist reranking, temperature calibration, sequence-shape anti-PRNG screening, minimum-value ≥ 200 distribution anomaly alerts, slash-alias resolution (e.g., `gpt-6-astra/6.1-sol`), 1 automatic retry for invalid samples, and optional **Prompt Image Mode**.
   - Adds **ModelTrace-inspired open-set rejection gates**: explicitly skips attribution for out-of-library models, and withholds verdicts when Top-1 calibrated confidence < 75% or Top-1/Top-2 dominance ratio < 1.65×.

4. **Layer 4 · Flagship Anti-Downgrade Sanity Probe**
   - Automatically enabled for flagship reasoning tiers and off by default for lightweight, uncensored, or image models.
   - Dynamically generates fresh, deterministic engineering tasks (multi-step conditional state-machine tracking, short boundary-condition JavaScript trace, and optional 16K structured-log needle retrieval) graded by exact JavaScript evaluation—zero subjective LLM judges and zero chain-of-thought extraction prompts.

## Quick Start (CLI)

Standard API verification via `npx` directly from GitHub (zero runtime dependencies, prebuilt ESM compatible with Node.js 20+ / 22+):

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

Or run directly from a local clone (uses prebuilt `dist/` on Node.js 20+, or native TypeScript on Node.js 22+):

```bash
git clone https://github.com/xiuai-labs/api-verify.git
cd api-verify
XIUAI_API_KEY="YOUR_API_KEY" node bin/cli.mjs \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

Real Claude Code CLI verification (no API key permission changes, under native Claude Code routing, requires official `claude` installed via `npm i -g @anthropic-ai/claude-code`):

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --via-claude-code \
  --base-url https://router-api.xiu.ai \
  --model claude-opus-5-5
```

Useful flags:
- `--via-claude-code` / `--cc` — Run via real local Claude Code CLI over transparent localhost proxy
- `--claude-cli-path <path>` — Override the `claude` binary path
- `--layers 1,2,3,4` — Run a specific subset of layers
- `--image-mode` — Send Layer 3 challenges as randomized PNG images
- `--with-ec2` / `--no-ec2` — Opt into (or explicitly disable) 62-class EC² active tokenizer probing (off by default)
- `--needle-16k` — Include the 16K structured-log needle retrieval task in Layer 4
- `--out report.json` — Save the sanitized report (API keys stripped) with SHA-256 digest
- `-v, --version` — Print `@xiuai/api-verify` package version
- `-h, --help` — Print CLI usage and options

## Programmatic ESM API

All package entry points resolve to prebuilt ESM JavaScript (`dist/*.js` and `worker/proxy.js`) with TypeScript declarations (`dist/*.d.ts` and `worker/proxy.d.ts`), requiring no TypeScript transpilation at runtime on Node.js 20+:

```js
import { runVerificationSuite, sanitizeReportForExport } from '@xiuai/api-verify'
import { runClaudeCodeVerificationSuite } from '@xiuai/api-verify/claude-code'
import { decodeCompressedDetector, scoreSharedOutputs } from '@xiuai/api-verify/dubias'
import { proxyRequest } from '@xiuai/api-verify/worker'
```

## Stateless Anti-SSRF CORS Proxy & Cloud Attestation KV Worker

Deploy `worker/proxy.js` on an isolated cookie-free subdomain (see `worker/wrangler.example.jsonc`). It provides:
- **Anti-SSRF Proxy (`POST /` and `POST /api/verify-proxy`)**: HTTPS port 443 public domains only; blocks IPv4/IPv6 literals, numeric IPs, private/loopback/link-local/CGNAT ranges, cloud metadata hosts, and internal TLDs; whitelisted protocol paths only; no redirects; no cookies; zero key storage; 128 KiB request body ceiling; per-IP rate limiting.
- **Zero-Local-Dependency Cloud Attestation (`GET / PUT /attestation.json`)**: Optional `ATTESTATION_KV` binding + `ATTESTATION_WRITE_TOKEN` secret. `PUT /attestation.json` verifies the Bearer token in constant time, validates record schema (including check/candidate/task arrays) and unique `protocol:model` keys, recomputes `snapshotSha256`, verifies stored live KV snapshots by recomputing their content SHA-256, supports an application-level optimistic precondition check via `X-Expected-Snapshot-Sha256` against the KV read result to block stale sequential overwrites (`HTTP 409 snapshot_conflict`; cross-run publish serialization for scheduled runs and standard-input manual runs is handled by the GitHub Actions top-level `concurrency` queue rather than a strong atomic lock, because Cloudflare KV does not provide atomic compare-and-swap locks for concurrent PUTs), handles corrupted or tampered KV payloads fail-closed by default (returning `HTTP 409 snapshot_conflict` when `X-Expected-Snapshot-Sha256` is supplied, or `HTTP 409 existing_snapshot_corrupted` when omitted, and allowing recovery overwrite only when `X-Allow-Snapshot-Shrink: 1` is explicitly sent), and enforces a server-side snapshot shrink guard (`HTTP 409 snapshot_shrink_blocked` if an existing live snapshot has ≥ 5 unique records and the incoming payload has `< Math.ceil(existingCount * 0.5)`, unless `X-Allow-Snapshot-Shrink: 1` is explicitly sent); `GET /attestation.json` serves the latest sealed JSON publicly with `Access-Control-Allow-Origin: *` and `Cache-Control: public, max-age=300, stale-while-revalidate=3600` (or `Cache-Control: no-store` when `_ts` query or `Cache-Control: no-cache` is supplied).

## Automated Cloud Attestation (Zero Local Machine Dependency)

Never fabricate snapshots. Run locally or schedule via `scripts/github-attestation.workflow.yml` (runs on GitHub-hosted `ubuntu-latest`, installs official `@anthropic-ai/claude-code`, tests all supported active Claude/GPT/Gemini text models daily with `--claude-tracks both --sync-catalog`, publishes to Cloudflare KV via `ATTESTATION_PUBLISH_URL` + `ATTESTATION_WRITE_TOKEN`, and verifies readback schema and content SHA-256):

```bash
XIUAI_VERIFY_API_KEY="YOUR_TEST_KEY" node --experimental-strip-types scripts/attestation-cron.mjs \
  --sync-catalog \
  --claude-tracks both \
  --base-url https://router-api.xiu.ai \
  --no-publish \
  --out ./attestation.json
```

To publish to Cloudflare KV, omit `--no-publish` and supply `ATTESTATION_WRITE_TOKEN` together with `--publish-url https://verify-proxy.xiu.ai/attestation.json`.

Built-in multi-layer snapshot safeguards help guard a full live snapshot against partial or concurrent runs:
- **Workflow `publish_mode` (`auto` | `dry-run` | `merge`) & Publish Serialization**: Scheduled runs always execute full `--sync-catalog` publishing. Under manual `workflow_dispatch`, leaving `targets` empty triggers full publishing under `auto`, passing non-empty `targets` defaults to `dry-run` with no publish credentials injected, and `publish_mode=merge` with non-empty `targets` performs safe incremental updates. Scheduled runs and standard-input manual publish runs (empty `targets` for full runs, or `publish_mode=merge` with non-empty `targets`) share a single serial `concurrency` queue (`cancel-in-progress: false`), while `auto` dry runs with non-empty `targets` and explicit `dry-run` runs execute concurrently; do not pass whitespace-only `targets`, because the workflow groups by raw input values and, under `publish_mode=auto`, whitespace-only `targets` would be routed to the dry-run concurrency group yet trigger a full publish (explicit `dry-run` still skips publishing, and `merge` enters the publish group and exits with an error).
- **CLI targeted safety (`--no-publish`, `--merge-existing`)**: Passing `--targets` validates every `<protocol>:<model>` entry strictly and refuses bare live overwrites by default. Use `--no-publish` for local/CI dry runs, or `--merge-existing` to fetch the uncached live snapshot (verifying content SHA-256 and `endpoint` / `dubiasBaseline` parity, fail-closed on errors), replace/append only the targeted `protocol:model` entries, re-seal `snapshotSha256`, and publish with the `X-Expected-Snapshot-Sha256` optimistic precondition check (automatically refetching and re-merging up to 2 times on `409 snapshot_conflict`).
- **Client & Worker Shrink Guard**: Both `publishWithQualityGuard` and `worker/proxy.js` count unique `protocol:model` records before `PUT`, fail closed if existing KV data is unreadable or corrupted, and reject drastic drops (`incomingCount < Math.ceil(existingCount * 0.5)` when `existingCount >= 5`) unless `--allow-snapshot-shrink` / `X-Allow-Snapshot-Shrink: 1` is explicitly supplied.

Supports `--resume` to skip already-passed models and tracks incrementally after verifying the local snapshot's content SHA-256, `endpoint`, and `dubiasBaseline`.

## Verification & Privacy Audit

```bash
npm run build
npm test
npm run typecheck
npm run privacy-audit
```

## License & Attribution

MIT License © 2026 XiuAI Team. See [LICENSE](./LICENSE) and [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for upstream MIT acknowledgements (`Ikaleio/dubias` and `xqy2006/ModelTrace`).
