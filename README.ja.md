# `@xiuai/api-verify`

[English](./README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | **日本語** | [Русский](./README.ru.md)

オープンソース・依存関係ゼロ・MIT ライセンスの多層 LLM API 正規性検証エンジン、CLI、実 Claude Code 透過プローブランナー、およびステートレスな SSRF 対策 CORS プロキシ + クラウド認証（Attestation）KV Worker です。

- パッケージ：`@xiuai/api-verify`（`v1.0.1`、Node.js `>=20.0.0`、事前ビルド済み ESM）
- リポジトリ：`https://github.com/xiuai-labs/api-verify`
- ホームページ / オンライン検証センター：`https://xiu.ai/ja/verify`
- Issue：`https://github.com/xiuai-labs/api-verify/issues`

プロバイダーの自己申告や主観的なランキングに依存せず、ネイティブプロトコルの透過性、暗号署名、トークナイザーの整合性、オープンソースの行動フィンガープリント、フラッグシップモデルの性能劣化チェックを客観的に検証できます。

## 4 層の検証アーキテクチャ

1. **Layer 1 · プロトコルと暗号署名の忠実度検証**
   - 実務に即した複数文のエンジニアリング向けペイロードを使用します（`hi` / `ping` / `reply with exactly` のような 1 語プローブは使用しません）。
   - **Claude デュアルトラック検証**：
     - **実 Claude Code CLI トラック（`--via-claude-code`）**：ローカル `127.0.0.1` の無改変透過プロキシ（ヘッダー改ざんなし、システムプロンプトやツール定義の削除なし）経由で公式の `claude -p` 実行ファイル（`--effort high`、自動フォールバック対応）を起動し、実際の 1× Claude Code ルーティング下で `signature_delta` / `redacted_thinking`、`returnedModel`、SSE タイミング、フラッグシップ推論を検証します。Claude Code は約 22K の公式組み込みシステムプロンプトとツール定義を注入するため、生プロンプトのトークナイザー検証（L2）と Dubias フィンガープリント（L3）はデフォルトでスキップされ、Standard API トラックで独立して検証されます（CC トラックで L3 を明示的に有効にする場合は `--layers 3` を指定します）。
     - **Standard API トラック（`/v1/messages`、`stream: true`）**：`thinking` / `signature_delta` / `redacted_thinking` の完全一致リプレイを伴うマルチターン思考継続、Prompt Cache の書き込みからヒットへの遷移（`tools` + ≥1,200 トークンの安定プレフィックス、`input + cache_creation + cache_read` で照合）、および S1 差分トークン計測を検証します。厳格なモデルではサンプリングおよび思考パラメーターを自動調整し、旧世代ティアでは安全にフォールバックします。
   - **Gemini ネイティブ（`/v1beta/models/{model}:generateContent` および `:streamGenerateContent?alt=sse`）**：`responseId` の Base64URL uint32 LE Unix タイムスタンプ復号、連続する動的 `thoughtSignature` の検証と完全一致リプレイ（思考ブロックを持たない Flash-Lite ティアでは安全にスキップ）、厳格な `responseJsonSchema` 検証（Markdown コードフェンスなし）、未登録モデルに対する HTTP 404 ルーティング確認、および決定論的な `usageMetadata.promptTokenCount` 差分計測を行います。
   - **OpenAI ネイティブ（`/v1/responses` および `/v1/chat/completions`、`stream: true`）**：ネイティブ Responses イベントストリームのライフサイクル検証、SSE 到着ジッターとバッファリング検出分析（TTFT、P50/P95 チャンク間隔、バースト比）、usage の完全性、およびカナリアエコー整合性を検証します。
   - **耐障害性とサーキットブレーカー**：一時的な `HTTP 429 / 503`（最大 3×）および `HTTP 502`（最大 2×）に対して指数バックオフでリトライします。`X-Xiu-Ban-Scope`、`HTTP 400` のポリシー／クライアント制限拒否、または Claude の `HTTP 403` クライアント種別制限レスポンスを受け取った場合は、リトライせず即座に停止します。

2. **Layer 2 · トークナイザー系統と非注入差分計測**
   - すべてのプロバイダー（Claude、GPT、Gemini）でデフォルトでは Layer 1 の自然文ペイロードによる S1 差分トークン計測を再利用し、日次のクラウド認証やブラウザでのデフォルト実行時に高頻度な短文 `max_tokens: 5` プローブを乱発しません。
   - 無改変の **Ikaleio/dubias** 62 クラス・ベイズ EC² トークナイザープローブバンク（`tokenizer_bank.json`）をオプトインの詳細検証として統合しています（CLI/cron では `--with-ec2`、UI では詳細オプションから有効化。Claude では `max_tokens >= 16` と直列スロットリングを強制）。実 Claude Code CLI トラックでは生プロンプトによるトークナイザー探索をスキップし、Standard API トラックに委ねます。

3. **Layer 3 · 数値フィンガープリント帰属 + オープンセット棄却**
   - 無改変の **Ikaleio/dubias** 84 モデル検出器（`shared_detector.bin`、読み込み時に SHA-256 を検証）を実行します。751 次元特徴量、WASM v2 による上位 4 候補のリランキング、温度スケーリング校正、シーケンス形状による PRNG 対策スクリーニング、最小値 ≥ 200 の分布異常アラート、スラッシュエイリアス解決（例：`gpt-6-astra/6.1-sol`）、無効サンプル時の 1 回自動リトライ、およびオプションの **Prompt Image Mode** を備えています。
   - **ModelTrace に着想を得たオープンセット棄却ゲート**を導入しています。ライブラリ外のモデルは明示的に帰属判定をスキップし、Top-1 校正信頼度 < 75% または Top-1/Top-2 優位比 < 1.65× の場合は断定を保留します。

4. **Layer 4 · フラッグシップ・ダウングレード防止サニティプローブ**
   - フラッグシップ推論ティアでは自動的に有効化され、軽量モデル・非検閲（uncensored）モデル・画像モデルではデフォルトで無効です。
   - 毎回新しく決定論的なエンジニアリング課題（複数ステップの条件付きステートマシン追跡、短い境界条件の JavaScript トレース、およびオプションの 16K 構造化ログからのニードル検索）を動的に生成し、厳密な JavaScript 評価のみで採点します。主観的な LLM ジャッジや思考過程（Chain-of-Thought）抽出プロンプトは使用しません。

## クイックスタート（CLI）

`npx` を使用して GitHub から直接 Standard API 検証を実行できます（実行時依存関係ゼロ、Node.js 20+ / 22+ 対応の事前ビルド済み ESM）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

またはローカルにクローンして直接実行できます（Node.js 20+ では事前ビルド済み `dist/` を使用、Node.js 22+ ではネイティブ TypeScript 実行にも対応）：

```bash
git clone https://github.com/xiuai-labs/api-verify.git
cd api-verify
XIUAI_API_KEY="YOUR_API_KEY" node bin/cli.mjs \
  --base-url https://router-api.xiu.ai \
  --protocol anthropic \
  --model claude-opus-5-5 \
  --json
```

実 Claude Code CLI による検証（API キーの権限変更不要、ネイティブ Claude Code ルーティング下で実行。事前に `npm i -g @anthropic-ai/claude-code` で公式 `claude` のインストールが必要）：

```bash
XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify \
  --via-claude-code \
  --base-url https://router-api.xiu.ai \
  --model claude-opus-5-5
```

主なオプション：
- `--via-claude-code` / `--cc` — ローカル透過プロキシ経由で実際の Claude Code CLI を実行して検証
- `--claude-cli-path <path>` — `claude` バイナリのパスを上書き指定
- `--layers 1,2,3,4` — 実行する検証レイヤーのサブセットを指定
- `--image-mode` — Layer 3 のチャレンジをランダム化した PNG 画像として送信
- `--with-ec2` / `--no-ec2` — 62 クラス EC² アクティブ・トークナイザープローブを有効化（または明示的に無効化、デフォルトは無効）
- `--needle-16k` — Layer 4 に 16K 構造化ログのニードル検索タスクを追加
- `--out report.json` — API キーを除去したサニタイズ済みレポートを SHA-256 ダイジェスト付きで保存
- `-v, --version` — `@xiuai/api-verify` のパッケージバージョンを表示
- `-h, --help` — CLI の使い方とオプション一覧を表示

## プログラマティック ESM API

すべてのパッケージエントリーポイントは事前ビルド済みの ESM JavaScript（`dist/*.js` および `worker/proxy.js`）と対応する TypeScript 型定義（`dist/*.d.ts` および `worker/proxy.d.ts`）に解決されるため、Node.js 20+ で実行時の TypeScript トランスパイルは不要です：

```js
import { runVerificationSuite, sanitizeReportForExport } from '@xiuai/api-verify'
import { runClaudeCodeVerificationSuite } from '@xiuai/api-verify/claude-code'
import { decodeCompressedDetector, scoreSharedOutputs } from '@xiuai/api-verify/dubias'
import { proxyRequest } from '@xiuai/api-verify/worker'
```

## ステートレス SSRF 対策 CORS プロキシ & クラウド認証 KV Worker

`worker/proxy.js` を Cookie の付かない独立したサブドメインにデプロイして使用します（設定例：`worker/wrangler.example.jsonc`）。以下の機能を提供します：
- **SSRF 対策プロキシ（`POST /` および `POST /api/verify-proxy`）**：HTTPS ポート 443 の公開ドメインのみ許可。IPv4/IPv6 リテラル、数値 IP、プライベート／ループバック／リンクローカル／CGNAT レンジ、クラウドメタデータホスト、内部 TLD をすべてブロックします。ホワイトリスト登録済みのプロトコルパスのみ許可し、リダイレクト禁止、Cookie なし、キー非保存、リクエストボディ上限 128 KiB、IP ごとのレート制限を備えます。
- **ローカルマシン非依存のクラウド認証（`GET / PUT /attestation.json`）**：任意の `ATTESTATION_KV` バインディングと `ATTESTATION_WRITE_TOKEN` シークレットで構成します。`PUT /attestation.json` は定数時間比較で Bearer トークンを検証し、レコードスキーマ（check/candidate/task 配列を含む）と `protocol:model` キーの一意性を確認したうえで `snapshotSha256` を再計算し、保存済みライブ KV スナップショットのコンテンツ SHA-256 を再計算して照合します。KV 読み取り結果に対して `X-Expected-Snapshot-Sha256` によるアプリケーション層の楽観的前提条件チェックを行い、古いスナップショットによる順次上書きを防止します（`HTTP 409 snapshot_conflict`。Cloudflare KV には並行 PUT の強原子的ロックがないため、定期実行および規定どおりに引数を渡した手動公開の直列化は強原子的ロックではなく GitHub Actions トップレベルの `concurrency` キューが担います）。破損・改ざんされた KV ペイロードはデフォルトでフェイルクローズとし（`X-Expected-Snapshot-Sha256` 指定時は `HTTP 409 snapshot_conflict`、未指定時は `HTTP 409 existing_snapshot_corrupted`）、復旧目的で `X-Allow-Snapshot-Shrink: 1` を明示した場合のみ上書き再構築を許可します。またサーバー側のスナップショット縮小ガードにより、既存ライブスナップショットに ≥ 5 件のユニークレコードがあり、新規ペイロードが `< Math.ceil(existingCount * 0.5)` の場合は、`X-Allow-Snapshot-Shrink: 1` が明示されない限り `HTTP 409 snapshot_shrink_blocked` で拒否します。`GET /attestation.json` は最新の確定済み JSON を `Access-Control-Allow-Origin: *` および `Cache-Control: public, max-age=300, stale-while-revalidate=3600` で公開配信します（`_ts` クエリまたは `Cache-Control: no-cache` 指定時は `Cache-Control: no-store`）。

## 自動クラウド認証（ローカルマシン非依存）

スナップショットを捏造しないでください。ローカルでのドライランのほか、`scripts/github-attestation.workflow.yml` による定期実行に対応しています（GitHub ホストの `ubuntu-latest` 上で動作し、公式 `@anthropic-ai/claude-code` をインストールしたうえで、`--claude-tracks both --sync-catalog` により稼働中の対応済み全 Claude/GPT/Gemini テキストモデルを毎日テストし、`ATTESTATION_PUBLISH_URL` + `ATTESTATION_WRITE_TOKEN` 経由で Cloudflare KV へ公開して、読み戻しスキーマとコンテンツ SHA-256 を検証します）：

```bash
XIUAI_VERIFY_API_KEY="YOUR_TEST_KEY" node --experimental-strip-types scripts/attestation-cron.mjs \
  --sync-catalog \
  --claude-tracks both \
  --base-url https://router-api.xiu.ai \
  --no-publish \
  --out ./attestation.json
```

Cloudflare KV へ公開する場合は、`--no-publish` を外し、`ATTESTATION_WRITE_TOKEN` と `--publish-url https://verify-proxy.xiu.ai/attestation.json` を指定してください。

部分実行や同時実行によって公開済みフルスナップショットが破損・上書きされるリスクを低減するため、多層のスナップショット保護機構を内蔵しています：
- **ワークフロー `publish_mode`（`auto` | `dry-run` | `merge`）と公開の直列化**：定期実行（schedule）は常にフルの `--sync-catalog` 公開を行います。手動 `workflow_dispatch` では、`targets` を空欄にすると `auto` でフル公開が実行され、空でない `targets` を指定するとデフォルトで `dry-run`（公開クレデンシャル未注入）となり、`publish_mode=merge` と空でない `targets` の組み合わせで安全な差分更新を行います。定期実行および規定どおりに引数を渡した手動公開（フル実行は `targets` を空欄、差分更新は `publish_mode=merge` と空でない `targets`）は単一の直列 `concurrency` キュー（`cancel-in-progress: false`）に入り、空でない `targets` を指定した `auto` ドライランと明示的な `dry-run` は並行実行されます。空白文字だけの `targets` は渡さないでください。現在のワークフローは生の入力値でグルーピングするため、`publish_mode=auto` では空白文字だけの `targets` がドライラン用グループに振り分けられつつフル公開を実行してしまいます（明示的な `dry-run` は引き続き公開をスキップし、`merge` は公開グループに入ってエラー終了します）。
- **CLI ターゲット実行時の安全ガード（`--no-publish`、`--merge-existing`）**：`--targets` を指定するとすべての `<protocol>:<model>` 項目が厳密に検証され、デフォルトではライブスナップショットへの直接上書きを拒否します。ローカルや CI のドライランには `--no-publish` を使用してください。差分反映には `--merge-existing` を使用すると、非キャッシュのライブスナップショットを取得してコンテンツ SHA-256 と `endpoint` / `dubiasBaseline` の一致を検証（エラー時はフェイルクローズ）し、対象の `protocol:model` エントリーのみを置換／追加して `snapshotSha256` を再封印したうえで、`X-Expected-Snapshot-Sha256` の楽観的前提条件チェック付きで公開します（`409 snapshot_conflict` 時は最大 2 回まで自動再取得・再マージ）。
- **クライアントおよび Worker 双方の縮小ガード**：`publishWithQualityGuard` と `worker/proxy.js` の双方が `PUT` 前にユニークな `protocol:model` レコード数を集計し、既存 KV データが読み取り不能または破損している場合はフェイルクローズします。また `existingCount >= 5` かつ `incomingCount < Math.ceil(existingCount * 0.5)` となる急激な件数減少は、`--allow-snapshot-shrink` / `X-Allow-Snapshot-Shrink: 1` が明示されない限り拒否されます。

`--resume` に対応しており、ローカルスナップショットのコンテンツ SHA-256、`endpoint`、および `dubiasBaseline` を検証したうえで、すでに合格済みのモデルとトラックをスキップして再開できます。

## 検証とプライバシー監査

```bash
npm run build
npm test
npm run typecheck
npm run privacy-audit
```

## ライセンスとクレジット

MIT License © 2026 XiuAI Team。アップストリーム MIT プロジェクト（`Ikaleio/dubias` および `xqy2006/ModelTrace`）の帰属表示については、[LICENSE](./LICENSE) および [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) を参照してください。
