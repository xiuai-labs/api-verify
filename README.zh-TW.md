# `@xiuai/api-verify`

[English](./README.md) | [简体中文](./README.zh-CN.md) | **繁體中文** | [日本語](./README.ja.md) | [Русский](./README.ru.md)

開源、零執行階段依賴、採 MIT 授權的多層 LLM API 真實性驗證引擎、命令列工具（CLI）、真實 Claude Code 透明探測執行器，以及無狀態防 SSRF CORS 代理與雲端認證 KV Worker。

- 套件名稱：`@xiuai/api-verify`（`v1.0.1`，Node.js `>=20.0.0`，預先建置 ESM）
- 程式碼儲存庫：`https://github.com/xiuai-labs/api-verify`
- 首頁 / 線上驗證中心：`https://xiu.ai/zh-hant/verify`
- 問題回報：`https://github.com/xiuai-labs/api-verify/issues`

用於直接驗證原生協定透傳、加密思考簽章、分詞器同源特徵、開源行為指紋與旗艦模型防降級邊界，無須依賴供應商自述或主觀排行榜。

## 四層驗證架構

1. **第 1 層 · 協定與加密保真驗證**
   - 採用貼近真實開發場景的多句工程請求載荷（不使用 `hi` / `ping` / `reply with exactly` 等單字探針）。
   - **Claude 雙軌驗證**：
     - **真實 Claude Code CLI 軌道（`--via-claude-code`）**：透過本機 `127.0.0.1` 零竄改透明代理（不偽造標頭、不移除系統提示詞或工具定義）執行官方 `claude -p` 執行檔（`--effort high`，支援自動回退），在真實 1× Claude Code 路由下驗證即時 `signature_delta` / `redacted_thinking`、`returnedModel`、SSE 時序與旗艦推理表現。由於 Claude Code 會注入官方約 22K 的內建系統提示詞與工具定義，此軌道預設略過裸提示詞分詞器（L2）與 Dubias 指紋（L3）檢查，改由標準 API 軌道獨立覆蓋（若需在 CC 軌道明確啟用 L3，可傳入 `--layers 3`）。
     - **標準 API 軌道（`/v1/messages`，`stream: true`）**：驗證多輪思考延續與 `thinking` / `signature_delta` / `redacted_thinking` 原樣重播、Prompt Cache 寫入至命中的狀態轉換（`tools` + ≥1,200-token 穩定前綴，依 `input + cache_creation + cache_read` 核對），以及 S1 差分 token 核對。針對參數嚴格的模型自動調整取樣與思考參數，並在舊款層級平滑回退。
   - **Gemini 原生（`/v1beta/models/{model}:generateContent` 與 `:streamGenerateContent?alt=sse`）**：`responseId` 的 Base64URL uint32 LE Unix 時間戳解碼、連續動態 `thoughtSignature` 驗證與原樣重播（無思考區塊的 Flash-Lite 層級自動略過）、嚴格 `responseJsonSchema` 驗證（零 Markdown 程式碼圍欄）、未上架模型 HTTP 404 路由檢查，以及確定性 `usageMetadata.promptTokenCount` 差分核對。
   - **OpenAI 原生（`/v1/responses` 與 `/v1/chat/completions`，`stream: true`）**：原生 Responses 事件串流生命週期驗證、SSE 抵達抖動與防緩衝分析（TTFT、P50/P95 分塊間隔、突發比率）、usage 完整性與金絲雀回顯一致性檢查。
   - **容錯與熔斷機制**：針對暫時性 `HTTP 429 / 503`（最多 3×）與 `HTTP 502`（最多 2×）執行指數退避重試。遇見 `X-Xiu-Ban-Scope`、`HTTP 400` 政策/用戶端限制拒絕，或 Claude `HTTP 403` 用戶端類型限制回應時，立即停止且不重試。

2. **第 2 層 · 分詞器同源驗證與免注入差分核對**
   - 跨所有供應商（Claude、GPT、Gemini）預設重用第 1 層自然語段的 S1 差分 token 核對，避免於日常雲端認證或瀏覽器預設執行期間發出高頻短 `max_tokens: 5` 探針請求。
   - 整合未修改的 **Ikaleio/dubias** 62 類貝氏 EC² 分詞器探針庫（`tokenizer_bank.json`）作為選用深度檢測（在 CLI/排程工作傳入 `--with-ec2`，或在介面進階選項啟用；對 Claude 強制要求 `max_tokens >= 16` 並循序節流）。真實 Claude Code CLI 軌道略過裸提示詞分詞器探測，交由標準 API 軌道執行。

3. **第 3 層 · 數值指紋歸因與開集拒識**
   - 執行未修改的 **Ikaleio/dubias** 84 模型偵測器（`shared_detector.bin`，載入時驗證 SHA-256），具備 751 維特徵、WASM v2 Top-4 候選重排、溫度校準、序列形態防 PRNG 篩查、最小值 ≥ 200 分佈異常警示、斜線別名解析（例如 `gpt-6-astra/6.1-sol`）、無效樣本自動重試 1 次，以及選用的**提示詞影像模式（Prompt Image Mode）**。
   - 加入受 **ModelTrace** 啟發的**開集拒識閘道**：庫外模型明確略過歸因；當 Top-1 校準信心度 < 75% 或 Top-1/Top-2 優勢比 < 1.65× 時保留判定，不強行輸出結論。

4. **第 4 層 · 旗艦防降級合理性探針**
   - 針對旗艦推理層級自動啟用，對輕量、無審查（uncensored）或影像模型預設關閉。
   - 動態產生全新的確定性工程任務（多步驟條件狀態機追蹤、短邊界條件 JavaScript 執行追蹤，以及選用的 16K 結構化紀錄大海撈針檢索），由精確 JavaScript 求值評分，無主觀 LLM 裁判，無思維鏈擷取提示詞。

## 快速開始（命令列）

透過 `npx` 直接從 GitHub 執行標準 API 驗證（零執行階段依賴，預先建置 ESM 相容 Node.js 20+ / 22+）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

或從本機複製的儲存庫直接執行（Node.js 20+ 使用預先建置 `dist/`，Node.js 22+ 支援原生 TypeScript）：

```bash
git clone https://github.com/xiuai-labs/api-verify.git
cd api-verify
XIUAI_API_KEY="YOUR_API_KEY" node bin/cli.mjs \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

真實 Claude Code CLI 驗證（無須變更 API 金鑰權限，在原生 Claude Code 路由下執行；需先透過 `npm i -g @anthropic-ai/claude-code` 安裝官方 `claude`）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --via-claude-code \
  --base-url https://router-api.xiu.ai \
  --model claude-opus-5-5
```

常用旗標：
- `--via-claude-code` / `--cc` — 透過本機透明代理呼叫真實 Claude Code CLI 進行驗證
- `--claude-cli-path <path>` — 覆寫 `claude` 執行檔路徑
- `--layers 1,2,3,4` — 僅執行指定的驗證層子集
- `--image-mode` — 將第 3 層挑戰以隨機化 PNG 影像送出
- `--with-ec2` / `--no-ec2` — 明確啟用（或停用）62 類 EC² 主動分詞器探測（預設關閉）
- `--needle-16k` — 在第 4 層納入 16K 結構化紀錄大海撈針檢索任務
- `--out report.json` — 儲存去敏報告（已移除 API 金鑰）與 SHA-256 摘要
- `-v, --version` — 印出 `@xiuai/api-verify` 套件版本號
- `-h, --help` — 印出命令列用法與選項說明

## 程式化 ESM API

所有套件進入點均解析至預先建置的 ESM JavaScript（`dist/*.js` 與 `worker/proxy.js`）及對應 TypeScript 型別宣告（`dist/*.d.ts` 與 `worker/proxy.d.ts`），在 Node.js 20+ 上無須執行階段 TypeScript 轉譯：

```js
import { runVerificationSuite, sanitizeReportForExport } from '@xiuai/api-verify'
import { runClaudeCodeVerificationSuite } from '@xiuai/api-verify/claude-code'
import { decodeCompressedDetector, scoreSharedOutputs } from '@xiuai/api-verify/dubias'
import { proxyRequest } from '@xiuai/api-verify/worker'
```

## 無狀態防 SSRF CORS 代理與雲端認證 KV Worker

將 `worker/proxy.js` 部署在獨立的無 Cookie 子網域（請參考 `worker/wrangler.example.jsonc`），提供下列功能：
- **防 SSRF 代理（`POST /` 與 `POST /api/verify-proxy`）**：僅允許 HTTPS 443 埠的公開網域；攔截 IPv4/IPv6 字面值、數字 IP、私有/迴路/鏈路本地/CGNAT 網段、雲端中繼資料主機與內部 TLD；僅放行白名單協定路徑；禁止重新導向與 Cookie；零金鑰儲存；128 KiB 請求主體上限；依 IP 限流。
- **零本機依賴雲端認證（`GET / PUT /attestation.json`）**：選用綁定 `ATTESTATION_KV` 與 `ATTESTATION_WRITE_TOKEN` 金鑰。`PUT /attestation.json` 以常數時間比對 Bearer 權杖，驗證紀錄結構（包含 check/candidate/task 陣列）與唯一 `protocol:model` 鍵，重新計算 `snapshotSha256`，並透過重算內容 SHA-256 驗證已儲存的線上 KV 快照；支援基於 KV 讀取結果透過 `X-Expected-Snapshot-Sha256` 執行應用層樂觀前置檢查，攔截順序舊快照覆寫（回傳 `HTTP 409 snapshot_conflict`；因 Cloudflare KV 不提供並行 PUT 的強原子交易鎖，排程工作與按規範傳參的手動發布序列化由 GitHub Actions 頂層 `concurrency` 佇列負責，而非強原子鎖）；遇見損毀或遭竄改的 KV 載荷預設直接阻斷（fail-closed：帶入 `X-Expected-Snapshot-Sha256` 時回傳 `HTTP 409 snapshot_conflict`，未帶入時回傳 `HTTP 409 existing_snapshot_corrupted`，僅於明確帶入 `X-Allow-Snapshot-Shrink: 1` 恢復時才允許覆寫重建）；同時強制執行伺服器端快照縮水防護（若現有線上快照具備 ≥ 5 筆唯一紀錄且新寫入載荷 `< Math.ceil(existingCount * 0.5)`，即回傳 `HTTP 409 snapshot_shrink_blocked` 攔截，除非明確送出 `X-Allow-Snapshot-Shrink: 1`）。`GET /attestation.json` 公開回傳最新封存 JSON，附帶 `Access-Control-Allow-Origin: *` 與 `Cache-Control: public, max-age=300, stale-while-revalidate=3600`（若帶入 `_ts` 查詢參數或 `Cache-Control: no-cache` 標頭則回傳 `Cache-Control: no-store`）。

## 自動化雲端認證（零本機依賴）

絕不偽造快照。你可在本機演練，或透過 `scripts/github-attestation.workflow.yml` 排程執行（於 GitHub 託管的 `ubuntu-latest` 執行，安裝官方 `@anthropic-ai/claude-code`，每日以 `--claude-tracks both --sync-catalog` 測試全部受支援的啟用中 Claude/GPT/Gemini 文字模型，透過 `ATTESTATION_PUBLISH_URL` + `ATTESTATION_WRITE_TOKEN` 發布至 Cloudflare KV，並回讀驗證結構與內容 SHA-256）：

```bash
XIUAI_VERIFY_API_KEY="YOUR_TEST_KEY" node --experimental-strip-types scripts/attestation-cron.mjs \
  --sync-catalog \
  --claude-tracks both \
  --base-url https://router-api.xiu.ai \
  --no-publish \
  --out ./attestation.json
```

若需發布至 Cloudflare KV，請移除 `--no-publish` 並提供 `ATTESTATION_WRITE_TOKEN` 與 `--publish-url https://verify-proxy.xiu.ai/attestation.json`。

內建多層快照防護機制，協助防範局部執行或並行工作損毀、覆寫完整線上快照的風險：
- **工作流程 `publish_mode`（`auto` | `dry-run` | `merge`）與發布序列化**：排程執行一律進行全量 `--sync-catalog` 發布。手動 `workflow_dispatch` 中，將 `targets` 留空時於 `auto` 模式下執行全量發布，傳入非空 `targets` 預設採 `dry-run` 且不注入發布憑證，使用 `publish_mode=merge` 搭配非空 `targets` 則執行安全增量更新。排程工作與按規範傳參的手動發布工作（全量執行將 `targets` 留空，增量更新使用 `publish_mode=merge` 配非空 `targets`）會排入同一序列 `concurrency` 佇列（`cancel-in-progress: false`），而帶非空 `targets` 的 `auto` 演練與明確 `dry-run` 可並行執行；請勿傳入純空白 `targets`，因為目前工作流程依原始輸入值分組，在 `publish_mode=auto` 下純空白 `targets` 會被分入演練並行群組卻觸發全量發布（明確 `dry-run` 仍會略過發布，`merge` 則會進入發布群組並以錯誤結束）。
- **命令列定向安全防護（`--no-publish`、`--merge-existing`）**：傳入 `--targets` 時會嚴格驗證每筆 `<protocol>:<model>` 條目，並預設拒絕直接裸覆寫線上快照。本機或 CI 演練（dry-run）請使用 `--no-publish`；增量合併請使用 `--merge-existing`，以拉取略過快取的線上快照（驗證內容 SHA-256 及 `endpoint` / `dubiasBaseline` 一致性，遇錯直接阻斷），僅替換或附加目標 `protocol:model` 條目、重新封存 `snapshotSha256`，並透過 `X-Expected-Snapshot-Sha256` 樂觀前置檢查發布（遇到 `409 snapshot_conflict` 時自動重新拉取並合併，最多重試 2 次）。
- **用戶端與 Worker 雙重縮水防護**：`publishWithQualityGuard` 與 `worker/proxy.js` 均會在 `PUT` 前計算唯一 `protocol:model` 紀錄數，若現有 KV 資料無法讀取或損毀則直接阻斷（fail-closed），且在 `existingCount >= 5` 而 `incomingCount < Math.ceil(existingCount * 0.5)` 時拒絕大幅縮水寫入，除非明確傳入 `--allow-snapshot-shrink` / `X-Allow-Snapshot-Shrink: 1`。

支援 `--resume`，在驗證本機快照內容 SHA-256、`endpoint` 與 `dubiasBaseline` 一致後，自動略過已通過的模型與軌道並增量續跑。

## 本機驗證與隱私稽核

```bash
npm run build
npm test
npm run typecheck
npm run privacy-audit
```

## 授權條款與致謝

MIT License © 2026 XiuAI Team。上游 MIT 專案致謝（`Ikaleio/dubias` 與 `xqy2006/ModelTrace`）請參閱 [LICENSE](./LICENSE) 與 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
