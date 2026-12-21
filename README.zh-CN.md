# `@xiuai/api-verify`

[English](./README.md) | **简体中文** | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [Русский](./README.ru.md)

开源、零运行时依赖、MIT 协议的多层 LLM API 真实性验证引擎、CLI 工具、真实 Claude Code 透明探测运行器，以及无状态防 SSRF CORS 代理与云端认证 KV Worker。

- 包名：`@xiuai/api-verify`（`v1.0.1`，Node.js `>=20.0.0`，预构建 ESM）
- 代码仓库：`https://github.com/xiuai-labs/api-verify`
- 主页 / 在线验证中心：`https://xiu.ai/zh/verify`
- 问题反馈：`https://github.com/xiuai-labs/api-verify/issues`

用来直接验证原生协议透传、加密思考签名、分词器同源特征、开源行为指纹以及旗舰模型防降级边界，不依赖厂商自述或主观榜单。

## 四层验证体系

1. **第 1 层 · 协议与加密保真校验**
   - 构造贴近真实开发场景的多句工程负载（不使用 `hi` / `ping` / `reply with exactly` 类单词探针）。
   - **Claude 双轨验证**：
     - **真实 Claude Code CLI 轨道（`--via-claude-code`）**：通过本地 `127.0.0.1` 零篡改透明代理（不伪造请求头、不剥离系统提示词或工具定义）运行官方 `claude -p` 可执行文件（`--effort high`，支持自动回退），在真实 1× Claude Code 路由下验证实时 `signature_delta` / `redacted_thinking`、`returnedModel`、SSE 时序与旗舰推理表现。由于 Claude Code 会注入官方约 22K 内置系统提示词与工具定义，该轨道默认跳过裸提示词分词器（L2）与 Dubias 指纹（L3）检查，这两项由标准 API 轨道独立覆盖（如需在 CC 轨道显式开启 L3，可传入 `--layers 3`）。
     - **标准 API 轨道（`/v1/messages`，`stream: true`）**：验证多轮思考续接与 `thinking` / `signature_delta` / `redacted_thinking` 原样回放、Prompt Cache 写入到命中的状态切换（`tools` + ≥1,200-token 稳定前缀，按 `input + cache_creation + cache_read` 核对），以及 S1 差分 token 核对。针对参数严格的模型自动适配采样与思考配置，并在旧档位模型上平滑回退。
   - **Gemini 原生（`/v1beta/models/{model}:generateContent` 与 `:streamGenerateContent?alt=sse`）**：`responseId` 的 Base64URL uint32 LE Unix 时间戳解码、连续动态 `thoughtSignature` 校验与原样回放（无思考块的 Flash-Lite 档位自动跳过）、严格 `responseJsonSchema` 校验（不允许出现 Markdown 代码围栏）、未上架模型 HTTP 404 路由校验，以及确定性 `usageMetadata.promptTokenCount` 差分核对。
   - **OpenAI 原生（`/v1/responses` 与 `/v1/chat/completions`，`stream: true`）**：原生 Responses 事件流生命周期校验、SSE 到达抖动与防缓冲分析（TTFT、P50/P95 分块间隔、突发比）、usage 完整性及金丝雀回显一致性校验。
   - **容错与熔断机制**：对临时性 `HTTP 429 / 503`（最多 3×）和 `HTTP 502`（最多 2×）执行指数退避重试。遇到 `X-Xiu-Ban-Scope`、`HTTP 400` 策略/客户端限制拒绝，或 Claude `HTTP 403` 客户端类型限制响应时，立即停止且不做任何重试。

2. **第 2 层 · 分词器同源校验与免注入差分核对**
   - 对所有厂商（Claude、GPT、Gemini）默认复用第 1 层自然语段的 S1 差分 token 核对，避免在日常云端认证和浏览器默认运行期间发出高频短 `max_tokens: 5` 探针请求。
   - 集成未修改的 **Ikaleio/dubias** 62 类贝叶斯 EC² 分词器探针库（`tokenizer_bank.json`）作为可选深度检测（在 CLI/定时任务中通过 `--with-ec2` 开启，或在界面高级选项中启用；对 Claude 强制 `max_tokens >= 16` 并串行限速）。真实 Claude Code CLI 轨道跳过裸提示词分词器探测，交由标准 API 轨道负责。

3. **第 3 层 · 数值指纹归因与开集拒识**
   - 运行未修改的 **Ikaleio/dubias** 84 模型检测器（`shared_detector.bin`，加载时校验 SHA-256），包含 751 维特征、WASM v2 Top-4 候选重排、温度校准、序列形态防 PRNG 筛查、最小值 ≥ 200 分布异常告警、斜杠别名解析（例如 `gpt-6-astra/6.1-sol`）、无效样本自动重试 1 次，以及可选的**提示词图像模式（Prompt Image Mode）**。
   - 叠加受 **ModelTrace** 启发的**开集拒识门控**：库外模型显式跳过归因；当 Top-1 校准置信度 < 75% 或 Top-1/Top-2 优势比 < 1.65× 时保留结论，不强行判定。

4. **第 4 层 · 旗舰防降级合理性探针**
   - 对旗舰推理档位自动启用，对轻量、无审查（uncensored）或图像模型默认关闭。
   - 动态生成全新的确定性工程任务（多步条件状态机追踪、短边界条件 JavaScript 执行追踪，以及可选的 16K 结构化日志大海捞针检索），由精确 JavaScript 求值评分，无主观 LLM 裁判，无思维链提取提示词。

## 快速开始（CLI）

通过 `npx` 直接从 GitHub 运行标准 API 验证（零运行时依赖，预构建 ESM 兼容 Node.js 20+ / 22+）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

或从本地克隆直接运行（Node.js 20+ 使用预构建 `dist/`，Node.js 22+ 支持原生 TypeScript）：

```bash
git clone https://github.com/xiuai-labs/api-verify.git
cd api-verify
XIUAI_API_KEY="YOUR_API_KEY" node bin/cli.mjs \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

真实 Claude Code CLI 验证（无需改动 API Key 权限，在原生 Claude Code 路由下执行；需先通过 `npm i -g @anthropic-ai/claude-code` 安装官方 `claude`）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --via-claude-code \
  --base-url https://router-api.xiu.ai \
  --model claude-opus-5-5
```

常用参数：
- `--via-claude-code` / `--cc` — 通过本地透明代理调用真实 Claude Code CLI 执行验证
- `--claude-cli-path <path>` — 指定自定义的 `claude` 可执行文件路径
- `--layers 1,2,3,4` — 仅运行指定的验证层子集
- `--image-mode` — 以随机化 PNG 图像发送第 3 层指纹挑战
- `--with-ec2` / `--no-ec2` — 显式开启（或关闭）62 类 EC² 主动分词器探测（默认关闭）
- `--needle-16k` — 在第 4 层加入 16K 结构化日志大海捞针检索任务
- `--out report.json` — 保存脱敏报告（已移除 API Key）及 SHA-256 摘要
- `-v, --version` — 打印 `@xiuai/api-verify` 包版本号
- `-h, --help` — 打印 CLI 用法与参数说明

## 编程式 ESM API

所有包入口均指向预构建 ESM JavaScript（`dist/*.js` 与 `worker/proxy.js`）及对应 TypeScript 类型声明（`dist/*.d.ts` 与 `worker/proxy.d.ts`），在 Node.js 20+ 上无需运行时 TypeScript 转译：

```js
import { runVerificationSuite, sanitizeReportForExport } from '@xiuai/api-verify'
import { runClaudeCodeVerificationSuite } from '@xiuai/api-verify/claude-code'
import { decodeCompressedDetector, scoreSharedOutputs } from '@xiuai/api-verify/dubias'
import { proxyRequest } from '@xiuai/api-verify/worker'
```

## 无状态防 SSRF CORS 代理与云端认证 KV Worker

将 `worker/proxy.js` 部署在独立的无 Cookie 子域名上（参考 `worker/wrangler.example.jsonc`），提供两项能力：
- **防 SSRF 代理（`POST /` 与 `POST /api/verify-proxy`）**：仅允许 HTTPS 443 端口的公网域名；拦截 IPv4/IPv6 字面量、数字 IP、内网/回环/链路本地/CGNAT 网段、云元数据主机与内部 TLD；仅放行白名单协议路径；禁用重定向与 Cookie；不落盘保存密钥；128 KiB 请求体上限；按 IP 限流。
- **零本机依赖云端认证（`GET / PUT /attestation.json`）**：可选绑定 `ATTESTATION_KV` 与 `ATTESTATION_WRITE_TOKEN` 密钥。`PUT /attestation.json` 使用常量时间比对 Bearer Token，校验记录结构（含 check/candidate/task 数组）与 `protocol:model` 键唯一性，重算 `snapshotSha256`，并通过重算内容 SHA-256 核验现有线上 KV 快照；支持基于 KV 读取结果经由 `X-Expected-Snapshot-Sha256` 执行应用层乐观前置校验，拦截顺序旧快照覆盖（返回 `HTTP 409 snapshot_conflict`；因 Cloudflare KV 不提供并发 PUT 的强原子事务锁，定时任务与按规范传参的手动发布串行化由 GitHub Actions 顶层 `concurrency` 队列负责，而非强原子锁）；遇到损坏或被篡改的 KV 载荷默认直接阻断（fail-closed：携带 `X-Expected-Snapshot-Sha256` 时返回 `HTTP 409 snapshot_conflict`，未携带时返回 `HTTP 409 existing_snapshot_corrupted`，仅在显式携带 `X-Allow-Snapshot-Shrink: 1` 恢复时允许覆盖重建）；同时强制执行服务端快照缩水保护（若现有线上快照包含 ≥ 5 条唯一记录且新写入载荷 `< Math.ceil(existingCount * 0.5)`，则拒绝写入并返回 `HTTP 409 snapshot_shrink_blocked`，除非显式携带 `X-Allow-Snapshot-Shrink: 1`）。`GET /attestation.json` 公开返回最新封存 JSON，携带 `Access-Control-Allow-Origin: *` 和 `Cache-Control: public, max-age=300, stale-while-revalidate=3600`（当携带 `_ts` 查询参数或 `Cache-Control: no-cache` 请求头时返回 `Cache-Control: no-store`）。

## 自动化云端认证（零本机依赖）

绝不伪造快照。你可以在本地演练，或通过 `scripts/github-attestation.workflow.yml` 定时调度（运行在 GitHub 托管的 `ubuntu-latest`，安装官方 `@anthropic-ai/claude-code`，每日以 `--claude-tracks both --sync-catalog` 验证全部受支持的在售 Claude/GPT/Gemini 文本模型，经由 `ATTESTATION_PUBLISH_URL` + `ATTESTATION_WRITE_TOKEN` 发布到 Cloudflare KV，并回读校验结构与内容 SHA-256）：

```bash
XIUAI_VERIFY_API_KEY="YOUR_TEST_KEY" node --experimental-strip-types scripts/attestation-cron.mjs \
  --sync-catalog \
  --claude-tracks both \
  --base-url https://router-api.xiu.ai \
  --no-publish \
  --out ./attestation.json
```

如需发布到 Cloudflare KV，请去掉 `--no-publish` 并提供 `ATTESTATION_WRITE_TOKEN` 与 `--publish-url https://verify-proxy.xiu.ai/attestation.json`。

内置多层快照保护机制，帮助防范局部探测或并发任务损坏、覆盖全量线上快照的风险：
- **工作流 `publish_mode`（`auto` | `dry-run` | `merge`）与发布串行化**：定时任务始终执行全量 `--sync-catalog` 发布。在手动 `workflow_dispatch` 中，将 `targets` 留空时在 `auto` 模式下触发全量发布，传入非空 `targets` 默认走 `dry-run` 且不注入发布凭据，使用 `publish_mode=merge` 搭配非空 `targets` 则执行安全增量更新。定时任务以及按规范传参的手动发布任务（全量运行将 `targets` 留空，增量更新使用 `publish_mode=merge` 配非空 `targets`）会排入同一串行 `concurrency` 队列（`cancel-in-progress: false`），而带非空 `targets` 的 `auto` 演练与显式 `dry-run` 可并行执行；请勿传入纯空格 `targets`，因为当前工作流按原始输入值分组，在 `publish_mode=auto` 下纯空格 `targets` 会被分入演练并发组却触发全量发布（显式 `dry-run` 仍会跳过发布，`merge` 则会进入发布队列并以错误退出）。
- **CLI 定向安全保护（`--no-publish`、`--merge-existing`）**：传入 `--targets` 时会严格校验每一项 `<protocol>:<model>` 格式，并默认拒绝直接裸覆盖线上快照。本地或 CI 演练（dry-run）请使用 `--no-publish`；增量合并请使用 `--merge-existing`，它会拉取绕过缓存的线上快照（校验内容 SHA-256 以及 `endpoint` / `dubiasBaseline` 一致性，异常时直接阻断），仅替换或追加目标 `protocol:model` 记录，重新封存 `snapshotSha256`，并通过 `X-Expected-Snapshot-Sha256` 乐观前置校验发布（遇到 `409 snapshot_conflict` 时自动重新拉取并合并，最多重试 2 次）。
- **客户端与 Worker 双重缩水拦截**：`publishWithQualityGuard` 与 `worker/proxy.js` 都会在 `PUT` 前统计唯一 `protocol:model` 记录数；若现有 KV 数据不可读或损坏则直接阻断（fail-closed）；当 `existingCount >= 5` 且 `incomingCount < Math.ceil(existingCount * 0.5)` 时拦截剧烈缩水写入，除非显式传入 `--allow-snapshot-shrink` / `X-Allow-Snapshot-Shrink: 1`。

支持使用 `--resume` 在校验本地快照内容 SHA-256、`endpoint` 与 `dubiasBaseline` 一致后，跳过已通过的模型与轨道继续增量执行。

## 本地验证与隐私审计

```bash
npm run build
npm test
npm run typecheck
npm run privacy-audit
```

## 许可协议与致谢

MIT License © 2026 XiuAI Team。详见 [LICENSE](./LICENSE) 与 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) 中对上游 MIT 项目（`Ikaleio/dubias` 与 `xqy2006/ModelTrace`）的开源致谢。
