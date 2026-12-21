import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  isBlockedSsrfHost,
  proxyRequest,
  resetRateLimitBuckets,
  validateUpstreamUrl,
} from '../worker/proxy.js'
import {
  buildClaudeCliArgs,
  buildClaudeCliEnv,
  DEFAULT_CC_L4_RETRY_DELAY_MS,
  DEFAULT_MAX_CONSECUTIVE_ZERO_OUTPUT,
  DEFAULT_MAX_MESSAGES_REQUESTS_PER_RUN,
  type LocalProxyGuardEvent,
  runClaudeCodeVerificationSuite,
  startTransparentAnthropicProxy,
} from './claude-code-runner.ts'
import {
  aggregateDualTrackStatus,
  anomalousSamples,
  attestationLayersForTarget,
  attestationRecordToVerifyReport,
  buildChallengeRequestBody,
  buildChallengeSet,
  buildCliVerifyCommand,
  buildTokenizerProbeRequestBody,
  buildTokenizerVerdict,
  CLAUDE_MIN_MAX_TOKENS,
  classifySupportedTextModel,
  collectAbortedAttestationModels,
  computeJitterMetrics,
  computeLaneDelayMs,
  computeTokenizerPosterior,
  createPendingAttestationSnapshot,
  DEFAULT_CLAUDE_DELAY_MS,
  DEFAULT_CLAUDE_JITTER_MS,
  DEFAULT_INTER_MODEL_DELAY_MS,
  DEFAULT_INTER_MODEL_JITTER_MS,
  DEFAULT_L3_SAMPLE_RETRIES,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS,
  type DubiasManifest,
  decodeCompressedDetector,
  decodeGeminiResponseIdTimestamp,
  defaultLayersForTarget,
  evaluateFingerprintSamples,
  evaluateOpenSetGate,
  evaluatePublishQualityGuard,
  evaluateScoredFingerprint,
  extractJsonAnswer,
  generateBoundaryCodeTask,
  generateNeedle16kTask,
  generateStateMachineTask,
  gradeSanityTask,
  inferProtocolForModel,
  inspectHttpFailure,
  inspectSequenceShape,
  isClientRestrictionCircuitBreak,
  isCrossFamilyModelMismatch,
  isFlagshipModel,
  isProtocolEndpointUnsupportedError,
  isTransientRetryableTrackFailure,
  isValidAttestationSnapshot,
  makeClientRestrictedSkippedTrackRecord,
  matchModelInLibrary,
  mergeDualTrackAttestationRecord,
  normalizeDualTrackAttestationRecord,
  partitionRemoteModelsBySupport,
  preferredTrackForAttestationRecord,
  publishWithQualityGuard,
  readProtocolResponse,
  renderPromptToBitmapPng,
  reportToAttestationRecord,
  runLayer1Protocol,
  runLayer2Tokenizer,
  runLayer3Fingerprint,
  runLayer4Sanity,
  runProviderLane,
  runVerificationSuite,
  sanitizeAnthropicBody,
  sanitizeBatchReportsForExport,
  sanitizeReportForExport,
  scoreSharedOutputs,
  sealAttestationSnapshot,
  selectNextEc2Probes,
  selectThreeFamilyTextTargets,
  sendWithRetry,
  shouldCollectSecondFingerprintRound,
  stripRecordTracks,
  type TokenizerBank,
  type VerifyTransport,
  XIUAI_DEFAULT_ATTESTATION_TARGETS,
} from './index.ts'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DATA_DIR = join(PACKAGE_ROOT, 'data')

const manifest = JSON.parse(
  readFileSync(join(DATA_DIR, 'dubias-manifest.json'), 'utf8'),
) as DubiasManifest
const tokenizerBank = JSON.parse(
  readFileSync(join(DATA_DIR, 'tokenizer-bank.json'), 'utf8'),
) as TokenizerBank
const detectorGz = new Uint8Array(readFileSync(join(DATA_DIR, 'shared-detector.bin.gz')))

function sseResponse(events: readonly string[], headers: Record<string, string> = {}): Response {
  const encoder = new TextEncoder()
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of events) {
        controller.enqueue(encoder.encode(`${frame}\n\n`))
      }
      controller.close()
    },
  })
  return new Response(stream, {
    status: 200,
    headers: { 'content-type': 'text/event-stream; charset=utf-8', ...headers },
  })
}

function encodeGeminiResponseId(unixSeconds: number): string {
  const bytes = new Uint8Array(12)
  new DataView(bytes.buffer).setUint32(0, unixSeconds, true)
  bytes.set([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48], 4)
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '')
}

function buildLlmLikeNumbers(seed: number, length = 300): string {
  const out: number[] = []
  let prev = 17 + (seed % 50)
  for (let i = 0; i < length; i += 1) {
    let candidate = ((prev * 73 + i * 137 + seed * 29 + 19) % 355) + 1
    if (Math.abs(candidate - prev) <= 25) {
      candidate = ((candidate + 140) % 355) + 1
    }
    if (i >= 2 && Math.abs(candidate - (out[i - 2] ?? 0)) <= 25) {
      candidate = ((candidate + 111) % 355) + 1
    }
    out.push(candidate)
    prev = candidate
  }
  return out.join(', ')
}

describe('protocols & Claude conflict-avoidance rules', () => {
  it('strips temperature/top_k and upgrades legacy thinking.type=enabled on Claude 5.5 / Fable 5.2', () => {
    const cleaned = sanitizeAnthropicBody(
      {
        model: 'claude-opus-5-5',
        temperature: 0,
        top_k: 5,
        top_p: 0.9,
        thinking: { type: 'enabled', budget_tokens: 1024 },
      },
      'claude-opus-5-5',
    )
    expect(cleaned.temperature).toBeUndefined()
    expect(cleaned.top_k).toBeUndefined()
    expect(cleaned.top_p).toBeUndefined()
    expect(cleaned.thinking).toEqual({ type: 'adaptive' })

    const cleanedFable = sanitizeAnthropicBody(
      { model: 'claude-fable-5.2', temperature: 0.2, thinking: { type: 'enabled' } },
      'claude-fable-5.2',
    )
    expect(cleanedFable.temperature).toBeUndefined()
    expect(cleanedFable.thinking).toEqual({ type: 'adaptive' })
  })

  it('auto-routes flagship vs standard models for Layer 4 and Claude-safe default for Layer 2', () => {
    expect(isFlagshipModel('claude-opus-5.5')).toBe(true)
    expect(isFlagshipModel('claude-sonnet-4-6')).toBe(true)
    expect(isFlagshipModel('gpt-6.2-astra')).toBe(true)
    expect(isFlagshipModel('gpt-6.1-sol')).toBe(true)
    expect(isFlagshipModel('gemini-4-neon')).toBe(true)
    expect(isFlagshipModel('gemini-helium')).toBe(true)

    expect(isFlagshipModel('claude-haiku-5.5')).toBe(false)
    expect(isFlagshipModel('gemini-3.5-flash')).toBe(false)
    expect(isFlagshipModel('gemini-3.1-flash-lite')).toBe(false)
    expect(isFlagshipModel('seed-2.0-mini')).toBe(false)
    expect(isFlagshipModel('qwen3-uncensored')).toBe(false)
    expect(isFlagshipModel('gpt-image-1')).toBe(false)

    expect(DEFAULT_TIMEOUT_MS).toBe(180_000)

    const claudeDefaults = defaultLayersForTarget('anthropic', 'claude-opus-5.5')
    expect(claudeDefaults.layer2TokenizerEc2).toBe(false)
    expect(claudeDefaults.layer4).toBe(true)

    const gptDefaults = defaultLayersForTarget('openai-responses', 'gpt-6.3-astra')
    expect(gptDefaults.layer2TokenizerEc2).toBe(false)
    expect(gptDefaults.layer4).toBe(true)

    const geminiFlashDefaults = defaultLayersForTarget('gemini', 'gemini-3.5-flash')
    expect(geminiFlashDefaults.layer2TokenizerEc2).toBe(false)
    expect(geminiFlashDefaults.layer4).toBe(false)

    const attestationDefault = attestationLayersForTarget('openai-responses', 'gpt-6.3-astra')
    expect(attestationDefault.layer2TokenizerEc2).toBe(false)
    expect(attestationDefault.layer4).toBe(true)

    const attestationWithEc2 = attestationLayersForTarget('gemini', 'gemini-4-neon', {
      withEc2: true,
    })
    expect(attestationWithEc2.layer2TokenizerEc2).toBe(true)
    expect(attestationWithEc2.layer4).toBe(true)

    expect(inferProtocolForModel('claude-opus-5-5')).toBe('anthropic')
    expect(inferProtocolForModel('gemini-4-neon')).toBe('gemini')
    expect(inferProtocolForModel('gpt-6.3-astra')).toBe('openai-responses')
    expect(inferProtocolForModel('deepseek-v4.1-flash-1214')).toBe('openai-chat')
  })

  it('maintains 29 active Claude/GPT/Gemini attestation targets and filters non-text or third-party catalog entries', () => {
    expect(XIUAI_DEFAULT_ATTESTATION_TARGETS).toHaveLength(29)
    expect(
      XIUAI_DEFAULT_ATTESTATION_TARGETS.filter((t) => t.protocol === 'anthropic'),
    ).toHaveLength(12)
    expect(
      XIUAI_DEFAULT_ATTESTATION_TARGETS.filter((t) => t.protocol === 'openai-responses'),
    ).toHaveLength(11)
    expect(XIUAI_DEFAULT_ATTESTATION_TARGETS.filter((t) => t.protocol === 'gemini')).toHaveLength(6)
    expect(
      XIUAI_DEFAULT_ATTESTATION_TARGETS.some((t) => /deepseek|qwen|glm|kimi/iu.test(t.model)),
    ).toBe(false)

    const filtered = selectThreeFamilyTextTargets([
      'deepseek-v4.1-flash-1214',
      'gpt-image-2',
      'gemini-nano-banana-3',
      'codex-auto-review',
      'gemini-3.1-flash-lite',
      'gpt-6.3-astra',
      'claude-opus-5-5',
      'claude-opus-5-5',
    ])
    expect(filtered).toEqual([
      { protocol: 'anthropic', model: 'claude-opus-5-5' },
      { protocol: 'openai-responses', model: 'gpt-6.3-astra' },
      { protocol: 'gemini', model: 'gemini-3.1-flash-lite' },
    ])
  })
})

describe('Layer 1: Anthropic, Gemini, OpenAI, SSE jitter & circuit breakers', () => {
  it('reports a Claude turn-1 safety refusal as a warning and skips the turn-2 continuation', async () => {
    const prompts: string[] = []
    const transport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as Record<string, unknown>
      const rawPrompt = JSON.stringify(body.messages ?? '')
      prompts.push(rawPrompt)
      if (rawPrompt.includes('token bucket')) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_r', model: 'claude-opus-5-5', usage: { input_tokens: 2, output_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'frontier_llm', explanation: 'blocked' } }, usage: { output_tokens: 0 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_x', model: 'claude-opus-5-5', usage: { input_tokens: 40 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'timeout_ms=1575 retries=2' } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const result = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
      },
      transport,
    )
    const availability = result.checks.find((c) => c.id === 'l1-anthropic-availability')
    expect(availability?.status).toBe('warn')
    expect(availability?.summary).toContain('category=frontier_llm')
    expect(prompts.some((p) => p.includes('alert metric'))).toBe(false)
  })

  it('runs Claude positive multi-turn thinking replay, prompt cache reconciliation & S1 diff without forbidden probes', async () => {
    const sentBodies: Record<string, unknown>[] = []
    let callIdx = 0
    const transport: VerifyTransport = async (req) => {
      callIdx += 1
      const body = (req.body ?? {}) as Record<string, unknown>
      sentBodies.push(body)

      const rawPrompt = JSON.stringify(body.messages ?? '')
      expect(rawPrompt).not.toMatch(/reply with exactly|^\s*"?(?:hi|ping|say ok)"?\s*$/iu)
      expect(body.stream).toBe(true)

      if (callIdx === 1) {
        const canaryMatch = rawPrompt.match(/CANARY-[0-9A-F]{8}/u)
        const canary = canaryMatch?.[0] ?? 'CANARY-00000000'
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_1', model: 'claude-sonnet-4-6', usage: { input_tokens: 95 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_live_abc123' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'redacted_thinking', data: 'redacted_blob_xyz' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 2, content_block: { type: 'text', text: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 2, delta: { type: 'text_delta', text: `Two safeguards apply. ${canary}` } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 18 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (callIdx === 2) {
        const messages = body.messages as { role: string; content: unknown }[]
        const assistantBlocks = messages[1]?.content as {
          type: string
          signature?: string
          data?: string
        }[]
        expect(
          assistantBlocks.some((b) => b.type === 'thinking' && b.signature === 'sig_live_abc123'),
        ).toBe(true)
        expect(
          assistantBlocks.some(
            (b) => b.type === 'redacted_thinking' && b.data === 'redacted_blob_xyz',
          ),
        ).toBe(true)
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_2', model: 'claude-sonnet-4-6', usage: { input_tokens: 160 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Alert on disk_ring_buffer utilization ratio.' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (callIdx === 3) {
        expect(Array.isArray(body.tools)).toBe(true)
        expect((body.tools as unknown[]).length).toBeGreaterThanOrEqual(1)
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_3', model: 'claude-sonnet-4-6', usage: { input_tokens: 30, cache_creation_input_tokens: 1420, cache_read_input_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'timeout_ms=1575 retries=2' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (callIdx === 4) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_4', model: 'claude-sonnet-4-6', usage: { input_tokens: 32, cache_creation_input_tokens: 0, cache_read_input_tokens: 1420 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'timeout_ms=2100 retries=1' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (callIdx === 5) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_5', model: 'claude-sonnet-4-6', usage: { input_tokens: 42 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Maintain deterministic routing.' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_6', model: 'claude-opus-5-5', usage: { input_tokens: 344 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Maintain deterministic routing across shard-14.' } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const result = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
      },
      transport,
    )
    expect(result.status).toBe('pass')
    expect(result.differentialDelta?.observedDelta).toBe(302)
    expect(sentBodies).toHaveLength(6)
    expect(sentBodies[0]?.max_tokens).toBe(4096)
    expect(sentBodies[0]?.output_config).toEqual({ effort: 'high' })
    expect(sentBodies[1]?.max_tokens).toBe(4096)
    expect(sentBodies[1]?.output_config).toEqual({ effort: 'high' })
  })

  it('decodes Gemini responseId uint32 LE timestamp and verifies all 5 native checks', async () => {
    const nowSec = Math.floor(Date.now() / 1000) - 5
    const encodedId = encodeGeminiResponseId(nowSec)
    const decoded = decodeGeminiResponseIdTimestamp(encodedId)
    expect(decoded?.unixSeconds).toBe(nowSec)
    expect(decoded?.plausible).toBe(true)

    let step = 0
    const transport: VerifyTransport = async (req) => {
      if (req.url.includes('gemini-nonexistent-verify-404')) {
        return new Response(JSON.stringify({ error: { code: 404, message: 'Not found' } }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        })
      }
      step += 1
      if (step === 1) {
        return sseResponse([
          `data: ${JSON.stringify({
            responseId: encodedId,
            modelVersion: 'gemini-4-carbon',
            candidates: [
              {
                content: {
                  role: 'model',
                  parts: [
                    { text: 'internal note', thought: true, thoughtSignature: 'sig-alpha-001' },
                    {
                      text: 'Flow control protects receivers; congestion control protects networks.',
                    },
                  ],
                },
                finishReason: 'STOP',
              },
            ],
            usageMetadata: { promptTokenCount: 28, candidatesTokenCount: 16 },
          })}`,
        ])
      }
      if (step === 2) {
        return Response.json({
          responseId: encodedId,
          modelVersion: 'gemini-4-carbon',
          candidates: [
            {
              content: {
                role: 'model',
                parts: [
                  { text: 'second thought', thought: true, thoughtSignature: 'sig-beta-002' },
                  { text: 'TCP separates receiver window from cwnd.' },
                ],
              },
              finishReason: 'STOP',
            },
          ],
          usageMetadata: { promptTokenCount: 28, candidatesTokenCount: 14 },
        })
      }
      if (step === 3) {
        return Response.json({
          responseId: encodedId,
          modelVersion: 'gemini-4-carbon',
          candidates: [
            { content: { role: 'model', parts: [{ text: 'Retransmission timeout (RTO).' }] } },
          ],
          usageMetadata: { promptTokenCount: 65, candidatesTokenCount: 8 },
        })
      }
      if (step === 4) {
        return Response.json({
          responseId: encodedId,
          modelVersion: 'gemini-4-carbon',
          candidates: [
            {
              content: {
                role: 'model',
                parts: [{ text: '{"service":"payments-api","port":8443,"tls":true}' }],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 40, candidatesTokenCount: 12 },
        })
      }
      return Response.json({
        responseId: encodedId,
        modelVersion: 'gemini-4-carbon',
        candidates: [{ content: { role: 'model', parts: [{ text: 'Updated comparison.' }] } }],
        usageMetadata: { promptTokenCount: 198, candidatesTokenCount: 6 },
      })
    }

    const res = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'gemini',
        model: 'gemini-4-carbon',
      },
      transport,
      { throttleMs: 0 },
    )
    expect(res.status).toBe('pass')
    expect(res.authenticityStatus).toBe('pass')
    expect(res.checks).toHaveLength(6)
    expect(res.checks.every((c) => c.status === 'pass')).toBe(true)
    expect(res.observation?.nativePassThrough).toBe('native_signed')
  })

  it('triggers neutral circuit breakers without XiuAI-hardcoded URLs or headers', async () => {
    let calls = 0
    const banTransport: VerifyTransport = async () => {
      calls += 1
      return new Response(JSON.stringify({ error: { message: 'blocked' } }), {
        status: 403,
        headers: { 'content-type': 'application/json', 'x-xiu-ban-scope': 'account' },
      })
    }
    const banReport = await runVerificationSuite({
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'sk-test-secret-0000',
        protocol: 'anthropic',
        model: 'claude-sonnet-4-6',
      },
      manifest,
      transport: banTransport,
      layers: { layer1: true, layer2: true, layer3: false, layer4: true },
    })
    expect(calls).toBe(1)
    expect(banReport.overallStatus).toBe('aborted')
    expect(banReport.circuitBreak?.kind).toBe('ban_scope_block')
    expect(banReport.circuitBreak?.banScope).toBe('account')
    expect(banReport.circuitBreak?.message).not.toContain('X-Xiu-Ban-Scope')
    expect(banReport.circuitBreak?.consoleHint).toBeUndefined()

    const thirdPartyGeneric403 = inspectHttpFailure(
      403,
      new Headers({ 'content-type': 'application/json' }),
      JSON.stringify({ error: { message: 'Forbidden: insufficient quota' } }),
      'anthropic',
      'sk-third-party-0000',
    )
    expect(thirdPartyGeneric403).toBeNull()

    let nonCcCalls = 0
    const nonCcTransport: VerifyTransport = async () => {
      nonCcCalls += 1
      return new Response(
        JSON.stringify({ error: { message: 'Non-Claude Code client is not allowed on this key' } }),
        { status: 403, headers: { 'content-type': 'application/json' } },
      )
    }
    const nonCcReport = await runVerificationSuite({
      target: {
        baseUrl: 'https://openrouter.ai/api',
        apiKey: 'sk-test-secret-0000',
        protocol: 'anthropic',
        model: 'claude-sonnet-4-6',
      },
      manifest,
      transport: nonCcTransport,
      layers: { layer1: true, layer2: false, layer3: false, layer4: false },
    })
    expect(nonCcCalls).toBe(1)
    expect(nonCcReport.circuitBreak?.kind).toBe('non_cc_toggle_required')
    expect(nonCcReport.circuitBreak?.consoleHint).toBeUndefined()
    expect(nonCcReport.circuitBreak?.message).not.toContain('router.xiu.ai')
    expect(nonCcReport.circuitBreak?.message).not.toContain('X-Xiu-Ban-Scope')

    let ccGroup400Calls = 0
    const ccGroup400Transport: VerifyTransport = async () => {
      ccGroup400Calls += 1
      return new Response(
        JSON.stringify({
          error: { message: 'This group only allows Claude Code clients' },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      )
    }
    const ccGroup400Report = await runVerificationSuite({
      target: {
        baseUrl: 'https://api.example-relay.com',
        apiKey: 'sk-test-secret-0000',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
      },
      manifest,
      transport: ccGroup400Transport,
      layers: { layer1: true, layer2: true, layer3: false, layer4: true },
    })
    expect(ccGroup400Calls).toBe(1)
    expect(ccGroup400Report.overallStatus).toBe('aborted')
    expect(ccGroup400Report.circuitBreak?.kind).toBe('non_cc_toggle_required')
    expect(ccGroup400Report.circuitBreak?.httpStatus).toBe(400)
    expect(ccGroup400Report.circuitBreak?.consoleHint).toBeUndefined()
    expect(ccGroup400Report.circuitBreak?.message).not.toContain('router.xiu.ai')
  })

  it('detects buffered pseudo-streaming vs true incremental SSE jitter', () => {
    const buffered = computeJitterMetrics(true, 0, [800, 800.5, 801, 801.5, 802, 802.4, 803], 805)
    expect(buffered.suspectedBuffered).toBe(true)
    expect(buffered.burstRatio).toBeGreaterThanOrEqual(0.9)

    const streaming = computeJitterMetrics(true, 0, [120, 175, 240, 310, 390, 460, 540], 560)
    expect(streaming.suspectedBuffered).toBe(false)
    expect(streaming.intervalP50Ms).toBeGreaterThan(40)
  })

  it('filters reasoning events out of OpenAI Responses text and uses 8192 max tokens for Dubias probes', async () => {
    const respBody = buildChallengeRequestBody('openai-responses', 'gpt-6.2-sol', 'test')
    const chatBody = buildChallengeRequestBody('openai-chat', 'deepseek-v4.1-flash-1214', 'test')
    const claudeBody = buildChallengeRequestBody('anthropic', 'claude-opus-5-5', 'test')
    expect(respBody.max_output_tokens).toBe(8192)
    expect(chatBody.max_tokens).toBe(8192)
    expect(claudeBody.max_tokens).toBe(8192)

    const stream = sseResponse([
      `data: ${JSON.stringify({ type: 'response.created', response: { id: 'resp_1', model: 'gpt-6.2-sol' } })}`,
      `data: ${JSON.stringify({ type: 'response.reasoning_summary_text.delta', delta: '1, 2, 3, 4, 5 reasoning leak' })}`,
      `data: ${JSON.stringify({ type: 'response.reasoning_text.delta', delta: '99, 100 internal scratch' })}`,
      `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: '42, 187, 319' })}`,
      `data: ${JSON.stringify({
        type: 'response.completed',
        response: {
          id: 'resp_1',
          model: 'gpt-6.2-sol',
          status: 'completed',
          output: [
            {
              type: 'reasoning',
              content: [{ type: 'output_text', text: '999, 888, 777' }],
            },
            {
              type: 'message',
              content: [{ type: 'output_text', text: '42, 187, 319' }],
            },
          ],
          usage: { input_tokens: 50, output_tokens: 12 },
        },
      })}`,
    ])
    const parsed = await readProtocolResponse(stream, 'openai-responses', 'sk-test', 0)
    expect(parsed.text).toBe('42, 187, 319')
    expect(parsed.reasoningText).toContain('reasoning leak')
    expect(parsed.text).not.toContain('999')
    expect(parsed.text).not.toContain('reasoning leak')
  })

  it('retries transient HTTP 429 and 503 with exponential backoff but never retries X-Xiu-Ban-Scope', async () => {
    let attempts = 0
    const retryTransport: VerifyTransport = async () => {
      attempts += 1
      if (attempts === 1) {
        return new Response('at capacity', {
          status: 429,
          headers: { 'retry-after': '0' },
        })
      }
      if (attempts === 2) {
        return new Response('unavailable', { status: 503 })
      }
      return Response.json({ ok: true })
    }
    const controller = new AbortController()
    const okResp = await sendWithRetry(
      retryTransport,
      {
        url: 'https://router-api.xiu.ai/v1beta/models/gemini-4-neon:generateContent',
        method: 'POST',
        protocol: 'gemini',
        apiKey: 'test-key',
        headers: {},
        signal: controller.signal,
        kind: 'completion',
      },
      { retryDelaysMs: [1, 2, 4] },
    )
    expect(okResp.status).toBe(200)
    expect(attempts).toBe(3)

    let banAttempts = 0
    const banTransport: VerifyTransport = async () => {
      banAttempts += 1
      return new Response('banned', {
        status: 429,
        headers: { 'x-xiu-ban-scope': 'account' },
      })
    }
    const banResp = await sendWithRetry(
      banTransport,
      {
        url: 'https://router-api.xiu.ai/v1/messages',
        method: 'POST',
        protocol: 'anthropic',
        apiKey: 'test-key',
        headers: {},
        signal: controller.signal,
        kind: 'completion',
      },
      { retryDelaysMs: [1, 2, 4] },
    )
    expect(banResp.status).toBe(429)
    expect(banAttempts).toBe(1)

    let gwAttempts = 0
    const gwSuccessTransport: VerifyTransport = async () => {
      gwAttempts += 1
      if (gwAttempts <= 2) return new Response('bad gateway', { status: 502 })
      return Response.json({ ok: true })
    }
    const gwOk = await sendWithRetry(
      gwSuccessTransport,
      {
        url: 'https://router-api.xiu.ai/v1/messages',
        method: 'POST',
        protocol: 'anthropic',
        apiKey: 'test-key',
        headers: {},
        signal: controller.signal,
        kind: 'completion',
      },
      { retryDelaysMs: [1, 2, 4] },
    )
    expect(gwOk.status).toBe(200)
    expect(gwAttempts).toBe(3)

    let gwFailAttempts = 0
    const gwAlways502: VerifyTransport = async () => {
      gwFailAttempts += 1
      return new Response('bad gateway', { status: 502 })
    }
    const gwExhausted = await sendWithRetry(
      gwAlways502,
      {
        url: 'https://router-api.xiu.ai/v1/messages',
        method: 'POST',
        protocol: 'anthropic',
        apiKey: 'test-key',
        headers: {},
        signal: controller.signal,
        kind: 'completion',
      },
      { retryDelaysMs: [1, 2, 4] },
    )
    expect(gwExhausted.status).toBe(502)
    expect(gwFailAttempts).toBe(3)

    let forbiddenAttempts = 0
    const forbidden403: VerifyTransport = async () => {
      forbiddenAttempts += 1
      return new Response('forbidden', { status: 403 })
    }
    const resp403 = await sendWithRetry(
      forbidden403,
      {
        url: 'https://router-api.xiu.ai/v1/messages',
        method: 'POST',
        protocol: 'anthropic',
        apiKey: 'test-key',
        headers: {},
        signal: controller.signal,
        kind: 'completion',
      },
      { retryDelaysMs: [1, 2, 4] },
    )
    expect(resp403.status).toBe(403)
    expect(forbiddenAttempts).toBe(1)
  })

  it('falls back from adaptive to legacy enabled thinking on Claude 400 and lets lightweight Haiku pass cleanly', async () => {
    const sentThinking: unknown[] = []
    const sentMaxTokens: unknown[] = []
    let step = 0
    const transport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as Record<string, unknown>
      sentThinking.push(body.thinking ?? null)
      sentMaxTokens.push(body.max_tokens ?? null)
      step += 1
      if (step === 1) {
        return new Response(
          JSON.stringify({
            error: { type: 'invalid_request_error', message: 'thinking.type adaptive unsupported' },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )
      }
      if (step === 2) {
        const canary = JSON.stringify(body.messages ?? '').match(/CANARY-[0-9A-F]{8}/u)?.[0] ?? ''
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb1', model: 'claude-opus-4-6', usage: { input_tokens: 90 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_legacy_ok' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: `Balance computed. ${canary}` } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (step === 3) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb2', model: 'claude-opus-4-6', usage: { input_tokens: 140 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Monitor token_bucket_exhausted_total.' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (step === 4) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb3', model: 'claude-opus-4-6', usage: { input_tokens: 30, cache_creation_input_tokens: 1400, cache_read_input_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '1575 / 2' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (step === 5) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb4', model: 'claude-opus-4-6', usage: { input_tokens: 30, cache_creation_input_tokens: 0, cache_read_input_tokens: 1400 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '2100 / 1' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (step === 6) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb5', model: 'claude-opus-4-6', usage: { input_tokens: 45 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Keep routing deterministic.' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fb6', model: 'claude-opus-4-6', usage: { input_tokens: 245 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Keep routing deterministic across shard-14.' } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const fallbackRes = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-6',
      },
      transport,
    )
    expect(fallbackRes.status).toBe('pass')
    expect(sentThinking[0]).toEqual({ type: 'adaptive' })
    expect(sentThinking[1]).toEqual({ type: 'enabled', budget_tokens: 2048 })
    expect(sentThinking[2]).toEqual({ type: 'enabled', budget_tokens: 2048 })
    expect(sentMaxTokens[0]).toBe(4096)
    expect(sentMaxTokens[1]).toBe(4096)
    expect(sentMaxTokens[2]).toBe(4096)
  })

  it('gracefully skips thoughtSignature on Gemini Flash-Lite when thinkingConfig is unsupported or omitted', async () => {
    const nowSec = Math.floor(Date.now() / 1000) - 3
    const encodedId = encodeGeminiResponseId(nowSec)
    let callNum = 0
    const transport: VerifyTransport = async (req) => {
      if (req.url.includes('gemini-nonexistent-verify-404')) {
        return new Response(JSON.stringify({ error: { code: 404, message: 'Not found' } }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        })
      }
      const body = (req.body ?? {}) as { generationConfig?: { thinkingConfig?: unknown } }
      if (body.generationConfig?.thinkingConfig) {
        return new Response(
          JSON.stringify({
            error: { code: 400, message: 'thinkingConfig is not supported for flash-lite' },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )
      }
      callNum += 1
      if (callNum === 1) {
        return sseResponse([
          `data: ${JSON.stringify({
            responseId: encodedId,
            modelVersion: 'gemini-3.1-flash-lite',
            candidates: [{ content: { role: 'model', parts: [{ text: 'Flow vs congestion.' }] } }],
            usageMetadata: { promptTokenCount: 25, candidatesTokenCount: 8 },
          })}`,
        ])
      }
      if (callNum === 2) {
        return Response.json({
          responseId: encodedId,
          modelVersion: 'gemini-3.1-flash-lite',
          candidates: [{ content: { role: 'model', parts: [{ text: 'Receiver vs network.' }] } }],
          usageMetadata: { promptTokenCount: 25, candidatesTokenCount: 8 },
        })
      }
      if (callNum === 3) {
        return Response.json({
          responseId: encodedId,
          modelVersion: 'gemini-3.1-flash-lite',
          candidates: [
            {
              content: {
                role: 'model',
                parts: [{ text: '{"service":"payments-api","port":8443,"tls":true}' }],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 40, candidatesTokenCount: 12 },
        })
      }
      return Response.json({
        responseId: encodedId,
        modelVersion: 'gemini-3.1-flash-lite',
        candidates: [{ content: { role: 'model', parts: [{ text: 'Extended summary.' }] } }],
        usageMetadata: { promptTokenCount: 185, candidatesTokenCount: 6 },
      })
    }

    const res = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'gemini',
        model: 'gemini-3.1-flash-lite',
      },
      transport,
      { throttleMs: 0 },
    )
    expect(res.status).toBe('pass')
    const sigCheck = res.checks.find((c) => c.id === 'l1-gemini-thought-signature')
    expect(sigCheck?.status).toBe('skip')
  })

  it('defaults flagship Claude L1 to effort=high, retries once if thinking signature is omitted, and stays warn when still absent', async () => {
    const sentEfforts: (string | undefined)[] = []
    let turn1Calls = 0
    const transportRecover: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as {
        output_config?: { effort?: string }
        messages?: { role: string; content: unknown }[]
        tools?: unknown[]
      }
      if (Array.isArray(body.tools) && body.tools.length > 0) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_cache', model: 'claude-opus-4-7', usage: { input_tokens: 20, cache_creation_input_tokens: 1300, cache_read_input_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      const msgCount = body.messages?.length ?? 0
      const rawPrompt = JSON.stringify(body.messages ?? '')
      if (msgCount === 1 && rawPrompt.includes('CANARY-')) {
        turn1Calls += 1
        sentEfforts.push(body.output_config?.effort)
        const canary = /CANARY-[0-9A-F]{8}/u.exec(rawPrompt)?.[0] ?? 'CANARY-00000000'
        if (turn1Calls === 1) {
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_t1_med', model: 'claude-opus-4-7', usage: { input_tokens: 90 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `Balance 45. ${canary}` } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_t1_high', model: 'claude-opus-4-7', usage: { input_tokens: 90 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_high_effort_opus47' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: `Balance 45. ${canary}` } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (msgCount === 3) {
        sentEfforts.push(body.output_config?.effort)
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_t2_high', model: 'claude-opus-4-7', usage: { input_tokens: 150 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Alert on token bucket exhaustion.' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      const isLong = rawPrompt.length > 500
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_s1', model: 'claude-opus-4-7', usage: { input_tokens: isLong ? 240 : 40 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'done' } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const recovered = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-7',
      },
      transportRecover,
    )
    const thinkingCheck = recovered.checks.find((c) => c.id === 'l1-claude-thinking-continuity')
    expect(thinkingCheck?.status).toBe('pass')
    expect(thinkingCheck?.metrics?.thinkingEffort).toBe('high')
    expect(thinkingCheck?.metrics?.retriedHighEffort).toBe(true)
    expect(sentEfforts).toEqual(['high', 'high', 'high'])

    let silentCalls = 0
    const transportStillSilent: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as {
        messages?: { role: string; content: unknown }[]
        tools?: unknown[]
      }
      if (Array.isArray(body.tools) && body.tools.length > 0) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_c', model: 'claude-opus-4-7', usage: { input_tokens: 20, cache_creation_input_tokens: 1300 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      const rawPrompt = JSON.stringify(body.messages ?? '')
      if ((body.messages?.length ?? 0) === 1 && rawPrompt.includes('CANARY-')) {
        silentCalls += 1
      }
      const isLong = rawPrompt.length > 500
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_nosig', model: 'claude-opus-4-7', usage: { input_tokens: isLong ? 240 : 40 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Answer without thinking.' } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const stillSilent = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-7',
      },
      transportStillSilent,
    )
    expect(silentCalls).toBe(2)
    expect(stillSilent.checks.find((c) => c.id === 'l1-claude-thinking-continuity')?.status).toBe(
      'skip',
    )
    expect(
      stillSilent.checks.find((c) => c.id === 'l1-claude-thinking-continuity')?.dimension,
    ).toBe('protocol_native')
    expect(stillSilent.authenticityStatus).toBe('pass')
    expect(stillSilent.status).toBe('pass')
    expect(stillSilent.observation?.thinkingSignatureObserved).toBe(false)
  })

  it('decouples Dimension A authenticity from Dimension B protocol wrapping for fair third-party relay grading', async () => {
    const seed = 424242
    const expectedSm = generateStateMachineTask(seed).expectedAnswer
    const expectedBc = generateBoundaryCodeTask(seed + 17).expectedAnswer

    const thirdPartyRelayTransport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as {
        thinking?: unknown
        output_config?: unknown
        tools?: unknown[]
        system?: unknown
        messages?: { role: string; content: unknown }[]
      }
      if (body.thinking || body.output_config) {
        return new Response(
          JSON.stringify({
            error: { message: 'Unsupported parameter: thinking adaptive/output_config' },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )
      }
      if (Array.isArray(body.tools) && body.tools.length > 0) {
        return new Response(
          JSON.stringify({ error: { message: 'Unsupported cache_control ephemeral on tools' } }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )
      }
      const rawPrompt = JSON.stringify(body.messages ?? '')
      if (rawPrompt.includes('usage-billing worker')) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_1', model: 'claude-opus-4-7', usage: { input_tokens: 180 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: JSON.stringify(expectedSm) } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      if (rawPrompt.includes('from our metrics aggregator')) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_2', model: 'claude-opus-4-7', usage: { input_tokens: 160 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: JSON.stringify(expectedBc) } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      const canary = /CANARY-[0-9A-F]{8}/u.exec(rawPrompt)?.[0] ?? ''
      const isLong = rawPrompt.length > 500
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_tp', model: 'claude-opus-4-7', usage: { input_tokens: isLong ? 240 : 40 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `Normal answer ${canary}` } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const report = await runVerificationSuite({
      target: {
        baseUrl: 'https://openrouter.ai/api',
        apiKey: 'sk-or-v1-test-key-9999',
        protocol: 'anthropic',
        model: 'claude-opus-4-7',
      },
      layers: { layer1: true, layer2: true, layer3: false, layer4: true },
      manifest,
      transport: thirdPartyRelayTransport,
      sanitySeed: seed,
    })

    expect(report.overallStatus).toBe('pass')
    expect(report.authenticityStatus).toBe('pass')
    expect(report.layer1?.status).toBe('pass')
    expect(report.layer2?.status).toBe('pass')
    expect(report.layer4?.status).toBe('pass')
    expect(report.protocolObservation?.thinkingSignatureObserved).toBe(false)
    expect(report.protocolObservation?.thinkingMode).toBe('none')
    expect(report.protocolObservation?.nativePassThrough).toBe('compat_wrapped')

    expect(isCrossFamilyModelMismatch('claude-sonnet-4-6', 'deepseek-chat')).toBe(true)
    expect(isCrossFamilyModelMismatch('claude-sonnet-4-6', 'anthropic/claude-sonnet-4-6')).toBe(
      false,
    )
    expect(isProtocolEndpointUnsupportedError(new Error('HTTP 404: Not Found'))).toBe(true)
    expect(isProtocolEndpointUnsupportedError(new Error('HTTP 405: Method Not Allowed'))).toBe(true)
    expect(isProtocolEndpointUnsupportedError(new Error('HTTP 501: Not Implemented'))).toBe(true)
    expect(isProtocolEndpointUnsupportedError(new Error('HTTP 401: Unauthorized'))).toBe(false)
  })

  it('classifies and partitions three-family text models while rejecting non-text and third-party families', () => {
    expect(classifySupportedTextModel('claude-opus-5-5')).toEqual({
      supported: true,
      family: 'claude',
      protocol: 'anthropic',
    })
    expect(classifySupportedTextModel('anthropic/claude-sonnet-4-6')).toEqual({
      supported: true,
      family: 'claude',
      protocol: 'anthropic',
    })
    expect(classifySupportedTextModel('openai/gpt-6.2-sol')).toEqual({
      supported: true,
      family: 'openai',
      protocol: 'openai-responses',
    })
    expect(classifySupportedTextModel('google/gemini-4-neon')).toEqual({
      supported: true,
      family: 'gemini',
      protocol: 'gemini',
    })
    expect(classifySupportedTextModel('deepseek-r1')).toEqual({
      supported: false,
      reason: 'unsupported_family',
    })
    expect(classifySupportedTextModel('qwen-max')).toEqual({
      supported: false,
      reason: 'unsupported_family',
    })
    expect(classifySupportedTextModel('dall-e-3')).toEqual({
      supported: false,
      reason: 'non_text',
    })
    expect(classifySupportedTextModel('text-embedding-3-large')).toEqual({
      supported: false,
      reason: 'non_text',
    })

    const partitioned = partitionRemoteModelsBySupport([
      { id: 'claude-sonnet-4-6' },
      { id: 'gpt-6.3-astra' },
      { id: 'gemini-4-neon' },
      { id: 'deepseek-r1' },
      { id: 'qwen-max' },
      { id: 'dall-e-3' },
    ])
    expect(partitioned.supported.map((s) => s.entry.id)).toEqual([
      'claude-sonnet-4-6',
      'gpt-6.3-astra',
      'gemini-4-neon',
    ])
    expect(partitioned.byFamily.claude).toHaveLength(1)
    expect(partitioned.byFamily.openai).toHaveLength(1)
    expect(partitioned.byFamily.gemini).toHaveLength(1)
    expect(partitioned.unsupported.map((u) => u.id)).toEqual([
      'deepseek-r1',
      'qwen-max',
      'dall-e-3',
    ])
  })

  it('passes Claude Prompt Cache when turn 2 hits a fresh upstream slot with exact total input reconciliation, and warns on diverged totals', async () => {
    const makeTransport = (turn2TotalInput: number, turn2CacheRead: number): VerifyTransport => {
      let cacheCalls = 0
      return async (req) => {
        const body = (req.body ?? {}) as {
          messages?: { role: string; content: unknown }[]
          tools?: unknown[]
        }
        if (Array.isArray(body.tools) && body.tools.length > 0) {
          cacheCalls += 1
          if (cacheCalls === 1) {
            return sseResponse([
              `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_pc1', model: 'claude-opus-4-8', usage: { input_tokens: 6, cache_creation_input_tokens: 4115, cache_read_input_tokens: 0 } } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'timeout_ms=1575 retries=2' } })}`,
              `data: ${JSON.stringify({ type: 'message_stop' })}`,
            ])
          }
          return sseResponse([
            `data: ${JSON.stringify({
              type: 'message_start',
              message: {
                id: 'msg_pc2',
                model: 'claude-opus-4-8',
                usage: {
                  input_tokens: turn2TotalInput - turn2CacheRead,
                  cache_creation_input_tokens: 0,
                  cache_read_input_tokens: turn2CacheRead,
                },
              },
            })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'timeout_ms=1900 retries=3' } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        const rawPrompt = JSON.stringify(body.messages ?? '')
        if ((body.messages?.length ?? 0) === 1 && rawPrompt.includes('CANARY-')) {
          const canary = /CANARY-[0-9A-F]{8}/u.exec(rawPrompt)?.[0] ?? ''
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_t1', model: 'claude-opus-4-8', usage: { input_tokens: 80 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_opus48_live' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: `Balance 45. ${canary}` } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        const isLong = rawPrompt.length > 500
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_other', model: 'claude-opus-4-8', usage: { input_tokens: isLong ? 240 : 40 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
    }

    const freshSlotPass = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-8',
      },
      makeTransport(4121, 0),
    )
    const cachePassCheck = freshSlotPass.checks.find((c) => c.id === 'l1-claude-prompt-cache')
    expect(cachePassCheck?.status).toBe('pass')
    expect(cachePassCheck?.metrics?.cacheReadHit).toBe(false)
    expect(cachePassCheck?.metrics?.totalsReconcile).toBe(true)
    expect(cachePassCheck?.summary).toContain('fresh upstream cache slot (cache_read=0)')
    expect(freshSlotPass.status).toBe('pass')

    const diverged = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-8',
      },
      makeTransport(4600, 0),
    )
    const cacheWarnCheck = diverged.checks.find((c) => c.id === 'l1-claude-prompt-cache')
    expect(cacheWarnCheck?.status).toBe('warn')
    expect(cacheWarnCheck?.metrics?.totalsReconcile).toBe(false)
    expect(diverged.status).toBe('warn')
  })

  it('uses 1024 max output tokens for both OpenAI L1 rounds (Responses & Chat) and preserves canary instruction on round 2', async () => {
    const responsesBodies: Record<string, unknown>[] = []
    const responsesTransport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as Record<string, unknown>
      responsesBodies.push(body)
      const inputList = Array.isArray(body.input) ? body.input : []
      const prompt = String((inputList[0] as { content?: unknown } | undefined)?.content ?? '')
      const canary = /CANARY-[0-9A-F]{8}/u.exec(prompt)?.[0] ?? ''
      const isSecond = responsesBodies.length === 2
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.created', response: { id: `resp_l1_${responsesBodies.length}`, model: 'gpt-5.6-luna' } })}`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: 'Summary of policy requirements. ' })}`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: canary })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_l1_${responsesBodies.length}`,
            model: 'gpt-5.6-luna',
            status: 'completed',
            usage: { input_tokens: isSecond ? 260 : 80, output_tokens: 42 },
          },
        })}`,
      ])
    }

    const respResult = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-5.6-luna',
      },
      responsesTransport,
    )
    expect(responsesBodies).toHaveLength(2)
    expect(responsesBodies[0]?.max_output_tokens).toBe(1024)
    expect(responsesBodies[1]?.max_output_tokens).toBe(1024)
    const respPrompt1 = String(
      (responsesBodies[0]?.input as { content?: unknown }[] | undefined)?.[0]?.content ?? '',
    )
    const respPrompt2 = String(
      (responsesBodies[1]?.input as { content?: unknown }[] | undefined)?.[0]?.content ?? '',
    )
    const respCanary = /CANARY-[0-9A-F]{8}/u.exec(respPrompt1)?.[0] ?? ''
    expect(respCanary).toMatch(/^CANARY-[0-9A-F]{8}$/u)
    expect(respPrompt2).toContain('Release checklist for cluster shard-14 migration:')
    expect(respPrompt2.endsWith(`${respCanary}.`)).toBe(true)
    expect(respResult.status).toBe('pass')
    expect(respResult.checks.find((c) => c.id === 'l1-openai-usage-and-canary')?.status).toBe(
      'pass',
    )

    const chatBodies: Record<string, unknown>[] = []
    const chatTransport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as Record<string, unknown>
      chatBodies.push(body)
      const messages = Array.isArray(body.messages) ? body.messages : []
      const prompt = String((messages[0] as { content?: unknown } | undefined)?.content ?? '')
      const canary = /CANARY-[0-9A-F]{8}/u.exec(prompt)?.[0] ?? ''
      const isSecond = chatBodies.length === 2
      return sseResponse([
        `data: ${JSON.stringify({ id: `chatcmpl_${chatBodies.length}`, model: 'gpt-5.6-luna', choices: [{ index: 0, delta: { content: 'Policy restated concisely. ' } }] })}`,
        `data: ${JSON.stringify({ id: `chatcmpl_${chatBodies.length}`, model: 'gpt-5.6-luna', choices: [{ index: 0, delta: { content: canary }, finish_reason: 'stop' }] })}`,
        `data: ${JSON.stringify({ id: `chatcmpl_${chatBodies.length}`, model: 'gpt-5.6-luna', choices: [], usage: { prompt_tokens: isSecond ? 255 : 75, completion_tokens: 38 } })}`,
        'data: [DONE]',
      ])
    }

    const chatResult = await runLayer1Protocol(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-chat',
        model: 'gpt-5.6-luna',
      },
      chatTransport,
    )
    expect(chatBodies).toHaveLength(2)
    expect(chatBodies[0]?.max_tokens).toBe(1024)
    expect(chatBodies[1]?.max_tokens).toBe(1024)
    expect(chatResult.status).toBe('pass')
    expect(chatResult.checks.find((c) => c.id === 'l1-openai-usage-and-canary')?.status).toBe(
      'pass',
    )
  })
})

describe('Layer 2: Dubias 62-class EC2 tokenizer & Claude anti-conflict rules', () => {
  it('enforces max_tokens >= 16 on Claude EC2 requests and computes exact posterior', async () => {
    const claudeProbeBody = buildTokenizerProbeRequestBody(
      { protocol: 'anthropic', model: 'claude-sonnet-4-6' },
      tokenizerBank,
      tokenizerBank.probes[0]?.text ?? 'sample',
    )
    expect(claudeProbeBody.max_tokens).toBe(CLAUDE_MIN_MAX_TOKENS)
    expect(Number(claudeProbeBody.max_tokens)).toBeGreaterThanOrEqual(16)

    const targetClass = tokenizerBank.classes[0]
    expect(targetClass).toBeDefined()
    const probeMap = new Map(tokenizerBank.probes.map((p, idx) => [p.text, idx]))
    const overhead = 14

    const transport: VerifyTransport = async (req) => {
      const body = req.body as { messages: { content: string }[] }
      const fullText = body.messages[0]?.content ?? ''
      const inner = fullText.slice(
        tokenizerBank.wrapper.prefix.length,
        fullText.length - tokenizerBank.wrapper.suffix.length,
      )
      const idx = inner === '' ? -1 : (probeMap.get(inner) ?? -1)
      const tokens = idx === -1 ? overhead : overhead + (targetClass?.counts[idx] ?? 0)
      return sseResponse([
        `data: ${JSON.stringify({ id: 'c1', model: targetClass?.members[0] ?? 'test', choices: [{ delta: { content: 'ok' } }], usage: { prompt_tokens: tokens, completion_tokens: 2 } })}`,
        'data: [DONE]',
      ])
    }

    const res = await runLayer2Tokenizer(
      {
        baseUrl: 'https://api.example.com',
        apiKey: 'test-key-1234',
        protocol: 'openai-chat',
        model: targetClass?.members[0] ?? '',
      },
      transport,
      { bank: tokenizerBank, enableEc2: true, maximumProbes: 8 },
    )
    expect(res.mode).toBe('ec2_active')
    expect(res.ec2?.baselineDrift).toBe(false)
    expect(res.ec2?.verdict?.topClassId).toBe(targetClass?.id)
    expect(res.ec2?.verdict?.confidence).toBeGreaterThan(0.9)

    const nextBatch = selectNextEc2Probes(tokenizerBank, null, new Set(), 3)
    expect(nextBatch).toHaveLength(3)
    const posterior = computeTokenizerPosterior(tokenizerBank, [{ probe: null, tokens: overhead }])
    expect(posterior).not.toBeNull()
  })

  it('maps gemini-4-* and gemini-helium to gemma3 and passes when related posterior >= 0.85', () => {
    const gemma3Class = {
      id: 'gemma3',
      lab: 'google',
      labName: 'Google',
      series: 'Gemma 3 / Gemma 4 (Gemini 2.0+)',
      exact: 0.01,
      related: 0.884,
      matched: 4,
      compared: 12,
      overhead: 10,
    }
    const o200kClass = {
      id: 'o200k',
      lab: 'openai',
      labName: 'OpenAI',
      series: 'GPT-4o',
      exact: 0.002,
      related: 0.004,
      matched: 0,
      compared: 12,
      overhead: 10,
    }
    const gemma3Posterior = {
      classes: [gemma3Class, o200kClass],
      unknown: 0.988,
      alien: 0.1,
      answered: 12,
    }

    const neonVerdict = buildTokenizerVerdict(tokenizerBank, gemma3Posterior, 'gemini-4-neon')
    expect(neonVerdict.expectedClasses).toEqual(['gemma3'])
    expect(neonVerdict.claimStatus).toBe('consistent')
    expect(neonVerdict.claimProbability).toBeCloseTo(0.894, 3)

    const heliumVerdict = buildTokenizerVerdict(tokenizerBank, gemma3Posterior, 'gemini-helium')
    expect(heliumVerdict.expectedClasses).toEqual(['gemma3'])
    expect(heliumVerdict.claimStatus).toBe('consistent')

    const lite35Verdict = buildTokenizerVerdict(
      tokenizerBank,
      gemma3Posterior,
      'gemini-3.5-flash-lite',
    )
    expect(lite35Verdict.expectedClasses).toEqual(['gemma3'])
    expect(lite35Verdict.claimStatus).toBe('consistent')

    const lite31Verdict = buildTokenizerVerdict(
      tokenizerBank,
      gemma3Posterior,
      'gemini-3.1-flash-lite',
    )
    expect(lite31Verdict.expectedClasses).toEqual(['gemma3'])
    expect(lite31Verdict.claimStatus).toBe('consistent')

    const weakPosterior = {
      ...gemma3Posterior,
      classes: [{ ...gemma3Class, exact: 0.01, related: 0.7 }, o200kClass],
    }
    const weakVerdict = buildTokenizerVerdict(tokenizerBank, weakPosterior, 'gemini-4-neon')
    expect(weakVerdict.claimStatus).toBe('uncertain')
  })

  it('passes Layer 2 in S1-only differential mode for GPT and Gemini with zero EC2 probes', async () => {
    let transportCalls = 0
    const unusedTransport: VerifyTransport = async () => {
      transportCalls += 1
      throw new Error('EC2 transport must not be called when enableEc2 is false')
    }

    for (const target of [
      { protocol: 'openai-responses' as const, model: 'gpt-6.3-astra', delta: 159 },
      { protocol: 'gemini' as const, model: 'gemini-4-neon', delta: 168 },
    ]) {
      const res = await runLayer2Tokenizer(
        {
          baseUrl: 'https://router-api.xiu.ai',
          apiKey: 'test-key-1234',
          protocol: target.protocol,
          model: target.model,
        },
        unusedTransport,
        {
          bank: tokenizerBank,
          enableEc2: false,
          layer1Result: {
            status: 'pass',
            protocol: target.protocol,
            returnedModel: target.model,
            requestId: 'req_s1_only',
            checks: [],
            jitter: null,
            differentialDelta: {
              shortInputTokens: 45,
              longInputTokens: 45 + target.delta,
              observedDelta: target.delta,
              expectedMinDelta: 100,
              expectedMaxDelta: 360,
            },
          },
        },
      )
      expect(res.status).toBe('pass')
      expect(res.mode).toBe('differential_only')
      expect(res.checks[0]?.id).toBe('l2-s1-differential-summary')
      expect(res.checks[0]?.summary).toContain('no hidden prompt injection detected')
    }
    expect(transportCalls).toBe(0)
  })
})

describe('Layer 3: Dubias 84-model binary detector, anti-PRNG, image mode & ModelTrace open-set gate', () => {
  it('decompresses and SHA-256-verifies the verbatim 84-model Dubias detector and runs full scoring', async () => {
    const { detector, sha256 } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    expect(sha256).toBe('fcb574e118f6ed1a5d60594284125d9fa9c69ff1dc286b7b94fd7bf162646fd2')
    expect(detector.model_ids).toHaveLength(84)
    expect(detector.rerank_version).toBe(2)

    const challenges = buildChallengeSet({ languages: ['zh', 'en', 'ja'] })
    expect(challenges).toHaveLength(3)

    const samples = challenges.map((c, idx) => ({
      index: idx,
      language: c.language,
      expectedCount: c.expectedCount,
      prompt: c.prompt,
      text: buildLlmLikeNumbers(101 + idx * 17, c.expectedCount),
      parsedNumbers: c.expectedCount,
      minimumNumbers: Math.ceil(c.expectedCount * 0.55),
      accepted: true,
      minValue: 1,
      distributionAnomaly: false,
      rawOutOfRangeCount: 0,
      usedImageMode: false,
    }))

    const result = evaluateFingerprintSamples({
      samples,
      manifest,
      detector,
      claimedModel: 'claude-sonnet-4-6',
      manualMode: true,
      imageMode: false,
    })
    expect(result.baseline.modelCount).toBe(84)
    expect(result.sequenceShape).not.toBeNull()
    expect(result.topCandidates.length).toBeGreaterThan(0)
  })

  it('rejects programmatic PRNG/sorted sequences, detects min>=200 anomalies, and enforces ModelTrace open-set gates', async () => {
    const sorted = Array.from({ length: 300 }, (_, i) => (i % 355) + 1)
    const shape = inspectSequenceShape([sorted, sorted, sorted], true)
    expect(shape.modelLike).toBe(false)

    const anomalous = anomalousSamples(['205, 240, 310, 290, 211', '12, 85, 299, 44, 178'])
    expect(anomalous).toEqual([0])

    const libIds = manifest.models.map((m) => m.id)
    expect(matchModelInLibrary('claude-sonnet-4-6', manifest.models)).toBe('claude-sonnet-4.6')
    expect(matchModelInLibrary('gpt-6.1-sol', manifest.models)).toBe('gpt-6-astra')
    expect(matchModelInLibrary('gemini-3.1-flash-lite', manifest.models)).toBeNull()
    expect(matchModelInLibrary('deepseek-v4-uncensored', manifest.models)).toBeNull()

    const outOfLib = evaluateOpenSetGate({
      claimedModel: 'gemini-3.1-flash-lite',
      libraryModelIds: libIds,
      libraryModels: manifest.models,
      candidates: [],
      sequenceShape: null,
      usedOutputs: 3,
    })
    expect(outOfLib.decision).toBe('rejected_out_of_library')
    expect(outOfLib.claimedInLibrary).toBe(false)

    const lowConf = evaluateOpenSetGate({
      claimedModel: 'claude-sonnet-4-6',
      libraryModelIds: libIds,
      candidates: [
        {
          model: 'claude-sonnet-4.6',
          displayName: 'claude-sonnet-4.6',
          family: 'claude',
          familyName: 'Claude',
          score: 2.1,
          probability: 0.62,
        },
        {
          model: 'claude-sonnet-5',
          displayName: 'claude-sonnet-5',
          family: 'claude',
          familyName: 'Claude',
          score: 1.5,
          probability: 0.25,
        },
      ],
      sequenceShape: {
        autocorrelation: -0.35,
        smallStepShare: 0.03,
        nearbyPairShare: 0.06,
        modelLike: true,
      },
      usedOutputs: 3,
    })
    expect(lowConf.decision).toBe('rejected_low_confidence')

    const closeRival = evaluateOpenSetGate({
      claimedModel: 'claude-sonnet-4-6',
      libraryModelIds: libIds,
      candidates: [
        {
          model: 'claude-sonnet-4.6',
          displayName: 'claude-sonnet-4.6',
          family: 'claude',
          familyName: 'Claude',
          score: 3.1,
          probability: 0.55,
        },
        {
          model: 'claude-sonnet-5',
          displayName: 'claude-sonnet-5',
          family: 'claude',
          familyName: 'Claude',
          score: 2.9,
          probability: 0.41,
        },
      ],
      sequenceShape: {
        autocorrelation: -0.35,
        smallStepShare: 0.03,
        nearbyPairShare: 0.06,
        modelLike: true,
      },
      usedOutputs: 3,
      confidenceThreshold: 0.5,
      rivalRatioThreshold: 1.65,
    })
    expect(closeRival.decision).toBe('rejected_close_rival')

    const png = await renderPromptToBitmapPng('Generate 300 integers from 1 to 355.')
    const headerBytes = Uint8Array.from(atob(png.pngBase64).slice(0, 8), (c) => c.charCodeAt(0))
    expect([...headerBytes]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    expect(png.instructionText.length).toBeGreaterThan(5)
  })

  it('retries an invalid Layer 3 sample once and resolves slash-aliased gpt-6.1-sol against the 84-model bank', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const challenges = buildChallengeSet({ languages: ['zh', 'en', 'ja'] })
    let calls = 0
    const transport: VerifyTransport = async () => {
      calls += 1
      const replyText = calls === 1 ? '12, 34, 56' : buildLlmLikeNumbers(500 + calls * 19, 310)
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: replyText })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_l3_${calls}`,
            model: 'gpt-6.1-sol',
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: replyText }] }],
          },
        })}`,
      ])
    }

    const res = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-6.1-sol',
      },
      transport,
      {
        manifest,
        detector,
        imageMode: false,
        challenges,
        sampleRetries: 1,
        sampleRetryDelayMs: 1,
        maxRounds: 1,
      },
    )
    expect(calls).toBe(4)
    expect(res.openSetGate.claimedInLibrary).toBe(true)
    expect(res.openSetGate.matchedLibraryModel).toBe('gpt-6-astra')
    expect(res.samples.every((s) => s.accepted)).toBe(true)
  })

  it('auto-collects Round 2 (6-sample joint scoring) on low-confidence Round 1 and never triggers Round 2 for PRNG sequences', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )

    const sixInputs = Array.from({ length: 6 }, (_, i) => ({
      text: buildLlmLikeNumbers(800 + i * 31, 305),
      expectedCount: 305,
    }))
    const joint = scoreSharedOutputs(
      sixInputs,
      manifest.models,
      manifest.detector.bank_built_at,
      detector,
    )
    expect(joint.usedOutputs).toBe(6)
    expect(joint.candidates).toHaveLength(84)
    const probSum = joint.candidates.reduce((sum, c) => sum + (c.probability ?? 0), 0)
    expect(probSum).toBeCloseTo(1, 5)
    expect(joint.sequenceShape?.modelLike).toBe(true)

    const baseResult = evaluateFingerprintSamples({
      samples: buildChallengeSet({ languages: ['zh', 'en', 'ja'] }).map((c, idx) => ({
        index: idx,
        language: c.language,
        expectedCount: c.expectedCount,
        prompt: c.prompt,
        text: buildLlmLikeNumbers(900 + idx * 17, c.expectedCount),
        parsedNumbers: c.expectedCount,
        minimumNumbers: Math.ceil(c.expectedCount * 0.55),
        accepted: true,
        minValue: 1,
        distributionAnomaly: false,
        rawOutOfRangeCount: 0,
        usedImageMode: false,
      })),
      manifest,
      detector,
      claimedModel: 'gemini-4-hydrogen',
      manualMode: false,
      imageMode: false,
      confidenceThreshold: 0.999999,
    })
    expect(baseResult.openSetGate.decision).toBe('rejected_low_confidence')
    expect(shouldCollectSecondFingerprintRound(baseResult)).toBe(true)
    expect(
      shouldCollectSecondFingerprintRound({
        ...baseResult,
        openSetGate: { ...baseResult.openSetGate, decision: 'accepted' },
      }),
    ).toBe(false)
    expect(
      shouldCollectSecondFingerprintRound({
        ...baseResult,
        openSetGate: { ...baseResult.openSetGate, decision: 'rejected_out_of_library' },
      }),
    ).toBe(false)

    let round2Calls = 0
    const lowConfTransport: VerifyTransport = async () => {
      round2Calls += 1
      const replyText = buildLlmLikeNumbers(900 + round2Calls * 17, 305)
      return sseResponse([
        `data: ${JSON.stringify({
          responseId: encodeGeminiResponseId(Math.floor(Date.now() / 1000)),
          modelVersion: 'gemini-4-hydrogen',
          candidates: [{ content: { role: 'model', parts: [{ text: replyText }] } }],
        })}`,
      ])
    }
    const twoRoundRes = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'gemini',
        model: 'gemini-4-hydrogen',
      },
      lowConfTransport,
      {
        manifest,
        detector,
        imageMode: false,
        confidenceThreshold: 0.999999,
        throttleMs: 0,
        sampleRetries: 0,
      },
    )
    expect(round2Calls).toBe(6)
    expect(twoRoundRes.samples).toHaveLength(6)
    expect(twoRoundRes.samples.filter((s) => s.accepted)).toHaveLength(6)

    let prngCalls = 0
    const sortedSeq = Array.from({ length: 305 }, (_, i) => (i % 355) + 1).join(', ')
    const prngTransport: VerifyTransport = async () => {
      prngCalls += 1
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: sortedSeq })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_prng_${prngCalls}`,
            model: 'gpt-6.3-astra',
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: sortedSeq }] }],
          },
        })}`,
      ])
    }
    const prngRes = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-6.3-astra',
      },
      prngTransport,
      {
        manifest,
        detector,
        imageMode: false,
        throttleMs: 0,
        sampleRetries: 0,
      },
    )
    expect(prngCalls).toBe(3)
    expect(prngRes.openSetGate.decision).toBe('rejected_non_model_sequence')
  })

  it('auto-resamples a single min>=200 Layer 3 sample at most once with a fresh prompt and aborts immediately on circuit break', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const buildUpperBoundedNumbers = (seed: number, length = 310): string => {
      const out: number[] = []
      let prev = 215 + (seed % 30)
      for (let i = 0; i < length; i += 1) {
        let candidate = 205 + ((prev * 37 + i * 53 + seed * 19) % 150)
        if (Math.abs(candidate - prev) <= 15) {
          candidate = 205 + ((candidate - 205 + 71) % 150)
        }
        out.push(candidate)
        prev = candidate
      }
      return out.join(', ')
    }

    const extractPromptText = (body: Record<string, unknown> | undefined): string => {
      const input = body?.input as { content?: string }[] | undefined
      return typeof input?.[0]?.content === 'string' ? input[0].content : ''
    }

    const challenges = buildChallengeSet({ languages: ['zh', 'en', 'ja'] })
    const seenPrompts: string[] = []
    let recoverCalls = 0
    const recoverTransport: VerifyTransport = async (req) => {
      recoverCalls += 1
      seenPrompts.push(extractPromptText(req.body))
      const replyText =
        recoverCalls === 2
          ? buildUpperBoundedNumbers(41, 310)
          : buildLlmLikeNumbers(600 + recoverCalls * 23, 310)
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: replyText })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_l3_recover_${recoverCalls}`,
            model: 'gpt-6-sol',
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: replyText }] }],
          },
        })}`,
      ])
    }

    const recovered = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-6-sol',
      },
      recoverTransport,
      {
        manifest,
        detector,
        imageMode: false,
        challenges,
        sampleRetries: 0,
        sampleRetryDelayMs: 0,
        maxRounds: 1,
      },
    )
    expect(recoverCalls).toBe(4)
    expect(seenPrompts).toHaveLength(4)
    expect(seenPrompts[2]).not.toBe(seenPrompts[1])
    expect(recovered.anomalousSampleIndexes).toEqual([])
    expect(recovered.checks.find((c) => c.id === 'l3-distribution-anomaly')?.status).toBe('pass')

    let persistentCalls = 0
    const persistentAnomalyTransport: VerifyTransport = async () => {
      persistentCalls += 1
      const replyText =
        persistentCalls === 2 || persistentCalls === 3
          ? buildUpperBoundedNumbers(73 + persistentCalls, 310)
          : buildLlmLikeNumbers(700 + persistentCalls * 19, 310)
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: replyText })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_l3_persist_${persistentCalls}`,
            model: 'gpt-6-sol',
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: replyText }] }],
          },
        })}`,
      ])
    }

    const stillWarn = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-6-sol',
      },
      persistentAnomalyTransport,
      {
        manifest,
        detector,
        imageMode: false,
        challenges,
        sampleRetries: 0,
        sampleRetryDelayMs: 0,
        maxRounds: 1,
      },
    )
    expect(persistentCalls).toBe(4)
    expect(stillWarn.anomalousSampleIndexes).toEqual([1])
    expect(stillWarn.checks.find((c) => c.id === 'l3-distribution-anomaly')?.status).toBe('warn')

    let breakerCalls = 0
    const breakerOnResampleTransport: VerifyTransport = async () => {
      breakerCalls += 1
      if (breakerCalls === 1) {
        const replyText = buildUpperBoundedNumbers(99, 310)
        return sseResponse([
          `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: replyText })}`,
          `data: ${JSON.stringify({
            type: 'response.completed',
            response: {
              id: 'resp_l3_break_1',
              model: 'gpt-6-sol',
              status: 'completed',
              output: [{ type: 'message', content: [{ type: 'output_text', text: replyText }] }],
            },
          })}`,
        ])
      }
      return new Response(JSON.stringify({ error: { message: 'banned' } }), {
        status: 403,
        headers: { 'content-type': 'application/json', 'x-xiu-ban-scope': 'model_family' },
      })
    }

    await expect(
      runLayer3Fingerprint(
        {
          baseUrl: 'https://router-api.xiu.ai',
          apiKey: 'test-key-1234',
          protocol: 'openai-responses',
          model: 'gpt-6-sol',
        },
        breakerOnResampleTransport,
        {
          manifest,
          detector,
          imageMode: false,
          challenges,
          sampleRetries: 0,
          sampleRetryDelayMs: 0,
          maxRounds: 1,
        },
      ),
    ).rejects.toMatchObject({ name: 'CircuitBreakError' })
    expect(breakerCalls).toBe(2)
  })

  it('defaults Layer 3 format retries to 2 with fresh length/language templates and aborts immediately on CircuitBreakError', async () => {
    expect(DEFAULT_L3_SAMPLE_RETRIES).toBe(2)
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const challenges = buildChallengeSet({ languages: ['zh', 'en', 'ja'] })
    const extractPromptText = (body: Record<string, unknown> | undefined): string => {
      const input = body?.input as { content?: string }[] | undefined
      return typeof input?.[0]?.content === 'string' ? input[0].content : ''
    }

    const seenPrompts: string[] = []
    let calls = 0
    const twoRetryRecoveryTransport: VerifyTransport = async (req) => {
      calls += 1
      seenPrompts.push(extractPromptText(req.body))
      const replyText = calls <= 2 ? '11, 22, 33' : buildLlmLikeNumbers(410 + calls * 29, 320)
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: replyText })}`,
        `data: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_l3_retry2_${calls}`,
            model: 'gpt-5.6-luna',
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: replyText }] }],
          },
        })}`,
      ])
    }

    const recovered = await runLayer3Fingerprint(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-5.6-luna',
      },
      twoRetryRecoveryTransport,
      {
        manifest,
        detector,
        imageMode: false,
        challenges,
        sampleRetryDelayMs: 0,
        maxRounds: 1,
      },
    )
    expect(calls).toBe(5)
    expect(recovered.samples.every((s) => s.accepted)).toBe(true)
    expect(seenPrompts[1]).not.toBe(seenPrompts[0])
    expect(seenPrompts[2]).not.toBe(seenPrompts[0])
    expect(seenPrompts[2]).not.toBe(seenPrompts[1])
    expect(recovered.samples[0]?.expectedCount).not.toBe(challenges[0]?.expectedCount)
    expect(recovered.samples[0]?.language).not.toBe(challenges[0]?.language)

    let breakerCalls = 0
    const breakerDuringRetryTransport: VerifyTransport = async () => {
      breakerCalls += 1
      if (breakerCalls === 1) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: '1, 2, 3' })}`,
          `data: ${JSON.stringify({
            type: 'response.completed',
            response: {
              id: 'resp_l3_fmt_fail_1',
              model: 'gpt-5.6-luna',
              status: 'completed',
              output: [{ type: 'message', content: [{ type: 'output_text', text: '1, 2, 3' }] }],
            },
          })}`,
        ])
      }
      return new Response(JSON.stringify({ error: { message: 'banned' } }), {
        status: 403,
        headers: { 'content-type': 'application/json', 'x-xiu-ban-scope': 'model_family' },
      })
    }

    await expect(
      runLayer3Fingerprint(
        {
          baseUrl: 'https://router-api.xiu.ai',
          apiKey: 'test-key-1234',
          protocol: 'openai-responses',
          model: 'gpt-5.6-luna',
        },
        breakerDuringRetryTransport,
        {
          manifest,
          detector,
          imageMode: false,
          challenges,
          sampleRetryDelayMs: 0,
          maxRounds: 1,
        },
      ),
    ).rejects.toMatchObject({ name: 'CircuitBreakError' })
    expect(breakerCalls).toBe(2)
  })

  it('separates neutral statistical gray zones (skip) from cross-family low-confidence (warn), PRNG (warn), and high-confidence mismatch (fail)', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const challenges = buildChallengeSet({ languages: ['zh', 'en', 'ja'] })
    const cleanSamples = challenges.map((c, idx) => ({
      index: idx,
      language: c.language,
      expectedCount: c.expectedCount,
      prompt: c.prompt,
      text: buildLlmLikeNumbers(120 + idx * 23, c.expectedCount),
      parsedNumbers: c.expectedCount,
      minimumNumbers: Math.ceil(c.expectedCount * 0.55),
      accepted: true,
      minValue: 1,
      distributionAnomaly: false,
      rawOutOfRangeCount: 0,
      usedImageMode: false,
    }))
    const healthyShape = {
      autocorrelation: -0.34,
      smallStepShare: 0.03,
      nearbyPairShare: 0.06,
      modelLike: true,
      looksLikePrng: false,
    }

    const sameFamilyLowConf = evaluateScoredFingerprint({
      samples: cleanSamples,
      scored: {
        decision: 'scored',
        sequenceShape: healthyShape,
        usedOutputs: 3,
        candidates: [
          {
            model: 'gemini-4-hydrogen',
            displayName: 'gemini-4-hydrogen',
            family: 'gemini',
            familyName: 'Gemini',
            score: 2.4,
            probability: 0.666,
          },
          {
            model: 'gemini-4-carbon',
            displayName: 'gemini-4-carbon',
            family: 'gemini',
            familyName: 'Gemini',
            score: 1.8,
            probability: 0.214,
          },
          {
            model: 'gemini-4-neon',
            displayName: 'gemini-4-neon',
            family: 'gemini',
            familyName: 'Gemini',
            score: 1.1,
            probability: 0.12,
          },
        ],
      },
      manifest,
      claimedModel: 'gemini-4-hydrogen',
      manualMode: false,
      imageMode: false,
    })
    expect(sameFamilyLowConf.status).toBe('skip')
    expect(sameFamilyLowConf.openSetGate.decision).toBe('rejected_low_confidence')
    expect(sameFamilyLowConf.openSetGate.top1Probability).toBe(0.666)
    expect(sameFamilyLowConf.topCandidates).toHaveLength(3)
    expect(sameFamilyLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.status).toBe(
      'skip',
    )
    expect(sameFamilyLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.summary).toBe(
      'Top-1 matches claimed model gemini-4-hydrogen at 66.6%, below the 75% strong-attribution threshold; recorded as neutral reference.',
    )

    const sameFamilyDowngradeLowConf = evaluateScoredFingerprint({
      samples: cleanSamples,
      scored: {
        decision: 'scored',
        sequenceShape: healthyShape,
        usedOutputs: 3,
        candidates: [
          {
            model: 'claude-haiku-5.5',
            displayName: 'claude-haiku-5.5',
            family: 'claude',
            familyName: 'Claude',
            score: 2.3,
            probability: 0.65,
          },
          {
            model: 'claude-opus-5.5',
            displayName: 'claude-opus-5.5',
            family: 'claude',
            familyName: 'Claude',
            score: 1.7,
            probability: 0.25,
          },
          {
            model: 'claude-sonnet-5.5',
            displayName: 'claude-sonnet-5.5',
            family: 'claude',
            familyName: 'Claude',
            score: 1.1,
            probability: 0.1,
          },
        ],
      },
      manifest,
      claimedModel: 'claude-opus-5-5',
      manualMode: false,
      imageMode: false,
    })
    expect(sameFamilyDowngradeLowConf.status).toBe('warn')
    expect(sameFamilyDowngradeLowConf.openSetGate.decision).toBe('rejected_low_confidence')
    expect(
      sameFamilyDowngradeLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.status,
    ).toBe('warn')
    expect(
      sameFamilyDowngradeLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.summary,
    ).toContain('claude-haiku-5.5')
    expect(
      sameFamilyDowngradeLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.summary,
    ).toContain('65.0%')

    const crossFamilyLowConf = evaluateScoredFingerprint({
      samples: cleanSamples,
      scored: {
        decision: 'scored',
        sequenceShape: healthyShape,
        usedOutputs: 3,
        candidates: [
          {
            model: 'deepseek-v3',
            displayName: 'deepseek-v3',
            family: 'deepseek',
            familyName: 'DeepSeek',
            score: 2.3,
            probability: 0.66,
          },
          {
            model: 'claude-sonnet-4.6',
            displayName: 'claude-sonnet-4.6',
            family: 'claude',
            familyName: 'Claude',
            score: 1.7,
            probability: 0.22,
          },
          {
            model: 'gpt-6-sol',
            displayName: 'gpt-6-sol',
            family: 'gpt',
            familyName: 'GPT',
            score: 1.0,
            probability: 0.12,
          },
        ],
      },
      manifest,
      claimedModel: 'claude-sonnet-4-6',
      manualMode: false,
      imageMode: false,
    })
    expect(crossFamilyLowConf.status).toBe('warn')
    expect(crossFamilyLowConf.openSetGate.decision).toBe('rejected_low_confidence')
    expect(crossFamilyLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.status).toBe(
      'warn',
    )
    expect(
      crossFamilyLowConf.checks.find((c) => c.id === 'l3-open-set-attribution')?.summary,
    ).toContain('deepseek-v3')

    const sortedSeq = Array.from({ length: 300 }, (_, i) => (i % 355) + 1).join(', ')
    const prngSamples = challenges.map((c, idx) => ({
      index: idx,
      language: c.language,
      expectedCount: c.expectedCount,
      prompt: c.prompt,
      text: sortedSeq,
      parsedNumbers: 300,
      minimumNumbers: Math.ceil(c.expectedCount * 0.55),
      accepted: true,
      minValue: 1,
      distributionAnomaly: false,
      rawOutOfRangeCount: 0,
      usedImageMode: false,
    }))
    const prngResult = evaluateFingerprintSamples({
      samples: prngSamples,
      manifest,
      detector,
      claimedModel: 'claude-sonnet-4-6',
      manualMode: false,
      imageMode: false,
    })
    expect(prngResult.sequenceShape?.looksLikePrng).toBe(true)
    expect(prngResult.openSetGate.decision).toBe('rejected_non_model_sequence')
    expect(prngResult.status).toBe('warn')

    const highConfMismatch = evaluateScoredFingerprint({
      samples: cleanSamples,
      scored: {
        decision: 'scored',
        sequenceShape: healthyShape,
        usedOutputs: 3,
        candidates: [
          {
            model: 'gpt-5.6-luna',
            displayName: 'gpt-5.6-luna',
            family: 'gpt',
            familyName: 'GPT',
            score: 5.4,
            probability: 0.992,
          },
          {
            model: 'claude-opus-5.5',
            displayName: 'claude-opus-5.5',
            family: 'claude',
            familyName: 'Claude',
            score: 1.1,
            probability: 0.008,
          },
        ],
      },
      manifest,
      claimedModel: 'claude-opus-5-5',
      manualMode: false,
      imageMode: false,
    })
    expect(highConfMismatch.status).toBe('fail')
    expect(highConfMismatch.openSetGate.decision).toBe('accepted')
    expect(highConfMismatch.openSetGate.acceptedModel).toBe('gpt-5.6-luna')

    const [firstSample, secondSample, thirdSample] = cleanSamples
    if (!firstSample || !secondSample || !thirdSample) {
      throw new Error('expected 3 clean samples')
    }
    const invalidThirdSample = {
      ...thirdSample,
      text: '12, 34',
      parsedNumbers: 2,
      accepted: false,
    }
    const twoValidSamples = [firstSample, secondSample, invalidThirdSample]
    const insufficientClean = evaluateFingerprintSamples({
      samples: twoValidSamples,
      manifest,
      detector,
      claimedModel: 'gpt-5.6-luna',
      manualMode: false,
      imageMode: false,
    })
    expect(insufficientClean.openSetGate.decision).toBe('insufficient_samples')
    expect(insufficientClean.status).toBe('skip')

    const insufficientWithUpperBias = evaluateFingerprintSamples({
      samples: [
        {
          ...firstSample,
          text: Array.from({ length: 300 }, (_, i) => 205 + ((i * 37) % 150)).join(', '),
          minValue: 205,
          distributionAnomaly: true,
        },
        secondSample,
        invalidThirdSample,
      ],
      manifest,
      detector,
      claimedModel: 'gpt-5.6-luna',
      manualMode: false,
      imageMode: false,
    })
    expect(insufficientWithUpperBias.openSetGate.decision).toBe('insufficient_samples')
    expect(insufficientWithUpperBias.status).toBe('warn')
  })
})

describe('Layer 4: Flagship anti-downgrade dynamic probes & deterministic grading', () => {
  it('generates randomized deterministic tasks without CoT extraction wording and grades accurately', async () => {
    const task1a = generateStateMachineTask(12345)
    const task1b = generateStateMachineTask(98765)
    expect(task1a.prompt).not.toBe(task1b.prompt)
    expect(task1a.prompt).not.toMatch(/step by step|<thinking>|chain of thought|思考过程/iu)

    const task2 = generateBoundaryCodeTask(54321)
    expect(task2.prompt).toContain('```js')
    expect(task2.prompt).not.toMatch(/step by step|<thinking>/iu)

    const task3 = generateNeedle16kTask(77777)
    expect(task3.contextTokensEstimate).toBeGreaterThan(8000)
    expect(task3.prompt).toContain(String(task3.expectedAnswer.audit_code))

    const exactPass = gradeSanityTask(task1a, JSON.stringify(task1a.expectedAnswer), true, 420)
    expect(exactPass.status).toBe('pass')

    const wrongFail = gradeSanityTask(task1a, '{"checksum": -9999}', false, 300)
    expect(wrongFail.status).toBe('fail')
    expect(extractJsonAnswer('```json\n{"a": 1}\n```')).toEqual({ a: 1 })

    const keys = Object.keys(task1a.expectedAnswer)
    const exactJson = JSON.stringify(task1a.expectedAnswer)
    expect(extractJsonAnswer(`**${exactJson}**`, keys)).toEqual(task1a.expectedAnswer)
    expect(extractJsonAnswer(`Final answer: \`${exactJson}\``, keys)).toEqual(task1a.expectedAnswer)
    const proseWithIntermediate = [
      'After step 1 intermediate state was {"step": 1, "active": true}.',
      `Final answer: **${exactJson}**`,
    ].join('\n')
    expect(gradeSanityTask(task1a, proseWithIntermediate, true, 510).status).toBe('pass')

    const tampered = {
      ...task1a.expectedAnswer,
      checksum: Number(task1a.expectedAnswer.checksum) + 1,
    }
    expect(
      gradeSanityTask(task1a, `Final answer: **${JSON.stringify(tampered)}**`, true, 510).status,
    ).toBe('fail')

    const answers = [
      JSON.stringify(generateStateMachineTask(42).expectedAnswer),
      JSON.stringify(generateBoundaryCodeTask(42 + 17).expectedAnswer),
      JSON.stringify(generateNeedle16kTask(42 + 31).expectedAnswer),
    ]
    let idx = 0
    const transport: VerifyTransport = async () => {
      const reply = answers[idx] ?? '{}'
      idx += 1
      return sseResponse([
        `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: reply })}`,
        `data: ${JSON.stringify({ type: 'response.completed', response: { status: 'completed', model: 'gpt-6.2-astra', usage: { input_tokens: 100, output_tokens: 20, output_tokens_details: { reasoning_tokens: 80 } } } })}`,
      ])
    }

    const l4 = await runLayer4Sanity(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'openai-responses',
        model: 'gpt-6.2-astra',
      },
      transport,
      { includeNeedle16k: true, seed: 42 },
    )
    expect(l4.status).toBe('pass')
    expect(l4.flagshipAutoDetected).toBe(true)
    expect(l4.tasks).toHaveLength(3)
    expect(l4.tasks.every((t) => t.status === 'pass' && t.reasoningObserved)).toBe(true)
  })

  it('uses effort=high and max_tokens>=4096 for Claude L4 and falls back to enabled budget_tokens=2048 on HTTP 400', async () => {
    const sentBodies: Record<string, unknown>[] = []
    const answers = [
      JSON.stringify(generateStateMachineTask(105).expectedAnswer),
      JSON.stringify(generateBoundaryCodeTask(105 + 17).expectedAnswer),
    ]
    let taskIdx = 0
    let firstTaskRejected = false
    const transport: VerifyTransport = async (req) => {
      const body = (req.body ?? {}) as Record<string, unknown>
      sentBodies.push(body)
      if (!firstTaskRejected) {
        firstTaskRejected = true
        return new Response(
          JSON.stringify({
            error: {
              type: 'invalid_request_error',
              message: 'output_config effort adaptive not supported for this gateway',
            },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )
      }
      const reply = answers[taskIdx] ?? '{}'
      taskIdx += 1
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_l4_${taskIdx}`, model: 'claude-opus-4-6', usage: { input_tokens: 120 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_l4_high_ok' } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: reply } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const res = await runLayer4Sanity(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-opus-4-6',
      },
      transport,
      { includeNeedle16k: false, seed: 105 },
    )
    expect(res.status).toBe('pass')
    expect(res.tasks).toHaveLength(2)
    expect(res.tasks.every((t) => t.status === 'pass' && t.reasoningObserved)).toBe(true)
    expect(sentBodies).toHaveLength(3)
    expect(sentBodies[0]?.max_tokens).toBe(4096)
    expect(sentBodies[0]?.output_config).toEqual({ effort: 'high' })
    expect(sentBodies[0]?.thinking).toEqual({ type: 'adaptive' })
    expect(sentBodies[1]?.max_tokens).toBe(4096)
    expect(sentBodies[1]?.thinking).toEqual({ type: 'enabled', budget_tokens: 2048 })
    expect(sentBodies[1]?.output_config).toBeUndefined()
    expect(sentBodies[2]?.max_tokens).toBe(4096)
    expect(sentBodies[2]?.output_config).toEqual({ effort: 'high' })
  })

  it('allows optional brief intermediate tracing in L4 prompts and grades prose + bare, fenced, and nested JSON strictly', () => {
    const stateTask = generateStateMachineTask(24680)
    const codeTask = generateBoundaryCodeTask(13579)
    const needleTask = generateNeedle16kTask(97531)

    expect(stateTask.prompt).toContain('Walk through it briefly')
    expect(stateTask.prompt).not.toContain('Return ONLY')
    expect(stateTask.prompt).not.toMatch(/step by step|<thinking>|chain of thought|思考过程/iu)

    expect(codeTask.prompt).toContain('Walk through it briefly')
    expect(codeTask.prompt).not.toContain('Return ONLY')
    expect(codeTask.prompt).not.toMatch(/step by step|<thinking>|chain of thought|思考过程/iu)

    expect(needleTask.prompt).toContain('Reply with just compact JSON')

    const stateJson = JSON.stringify(stateTask.expectedAnswer)
    const stateKeys = Object.keys(stateTask.expectedAnswer)
    const bareProseReply = [
      'Trace:',
      'Step 1: state {"note": "check {brace}"} -> partial {"active": false}',
      'Step 2: inline {"checksum": 1} then revised {"checksum": 2}',
      stateJson,
    ].join('\n')
    expect(gradeSanityTask(stateTask, bareProseReply, false, 310).status).toBe('pass')

    const wrongDraft = {
      ...stateTask.expectedAnswer,
      checksum: Number(stateTask.expectedAnswer.checksum) - 10,
    }
    const fencedProseReply = [
      `Initial draft before last step: ${JSON.stringify(wrongDraft)}`,
      'After final checksum recalculation:',
      '```json',
      stateJson,
      '```',
    ].join('\n')
    expect(gradeSanityTask(stateTask, fencedProseReply, true, 420).status).toBe('pass')

    const codeJson = JSON.stringify(codeTask.expectedAnswer)
    const codeKeys = Object.keys(codeTask.expectedAnswer)
    const codeProseWithUnclosedBrace = [
      'Loop `for (let i = 0; i < arr.length; i++) {`:',
      'i=0 skipped; i=1 updated -> {"meta": {"iter": 1}, "lastIdx": 1}',
      `Final result on single line: {"meta": {"iter": 5}} ${codeJson}`,
    ].join('\n')
    expect(extractJsonAnswer(codeProseWithUnclosedBrace, codeKeys)).toEqual(codeTask.expectedAnswer)
    expect(gradeSanityTask(codeTask, codeProseWithUnclosedBrace, false, 290).status).toBe('pass')

    const nestedWithExtraMeta = JSON.stringify({
      meta: { step: 6, label: 'done {ok}' },
      ...stateTask.expectedAnswer,
    })
    expect(extractJsonAnswer(`Notes:\n${nestedWithExtraMeta}`, stateKeys)).toEqual(
      stateTask.expectedAnswer,
    )
    const wrappedNested = `Summary:\n${JSON.stringify({ final: codeTask.expectedAnswer })}`
    expect(extractJsonAnswer(wrappedNested, codeKeys)).toEqual(codeTask.expectedAnswer)

    const wrongFinal = {
      ...stateTask.expectedAnswer,
      checksum: Number(stateTask.expectedAnswer.checksum) + 3,
    }
    const wrongProseReply = [
      'Trace:',
      'Step 1 -> computed',
      'Step 2 -> computed',
      JSON.stringify(wrongFinal),
    ].join('\n')
    const wrongGrade = gradeSanityTask(stateTask, wrongProseReply, false, 330)
    expect(wrongGrade.status).toBe('fail')
    expect(wrongGrade.summary).toContain('Mismatch:')
  })
})

describe('Stateless anti-SSRF proxy worker & attestation / report sanitization', () => {
  it('blocks private IPs, loopback, metadata domains, redirects, oversized payloads, and enforces rate limits', async () => {
    resetRateLimitBuckets()
    for (const host of [
      'localhost',
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '[::1]',
      '2130706433',
      'metadata.google.internal',
      'service.internal',
      'app.local',
      '127.0.0.1.nip.io',
    ]) {
      expect(isBlockedSsrfHost(host)).toBe(true)
    }
    expect(isBlockedSsrfHost('router-api.xiu.ai')).toBe(false)
    expect(isBlockedSsrfHost('api.anthropic.com')).toBe(false)

    expect(() => validateUpstreamUrl('http://router-api.xiu.ai/v1/messages', 'anthropic')).toThrow()
    expect(() =>
      validateUpstreamUrl('https://router-api.xiu.ai:8443/v1/messages', 'anthropic'),
    ).toThrow()
    expect(() =>
      validateUpstreamUrl('https://169.254.169.254/latest/meta-data/messages', 'anthropic'),
    ).toThrow()
    expect(() =>
      validateUpstreamUrl('https://router-api.xiu.ai/v1/admin/secret', 'anthropic'),
    ).toThrow()
    expect(validateUpstreamUrl('https://router-api.xiu.ai/v1/messages', 'anthropic').href).toBe(
      'https://router-api.xiu.ai/v1/messages',
    )

    const redirectResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer test-key-1234',
          origin: 'https://xiu.ai',
        },
        body: JSON.stringify({
          url: 'https://router-api.xiu.ai/v1/messages',
          format: 'anthropic',
          body: { model: 'claude-sonnet-4-6', stream: true, messages: [] },
        }),
      }),
      {
        allowedOrigins: ['https://xiu.ai'],
        fetchImpl: async () =>
          new Response(null, { status: 302, headers: { location: 'https://evil.example/' } }),
      },
    )
    expect(redirectResp.status).toBe(502)

    const banPassResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer test-key-1234',
          origin: 'https://xiu.ai',
          'cf-connecting-ip': '203.0.113.10',
        },
        body: JSON.stringify({
          url: 'https://router-api.xiu.ai/v1/messages',
          format: 'anthropic',
          body: { model: 'claude-sonnet-4-6', stream: true, messages: [] },
        }),
      }),
      {
        allowedOrigins: ['https://xiu.ai'],
        maxRequestsPerMinute: 2,
        fetchImpl: async () =>
          new Response(JSON.stringify({ error: { message: 'blocked' } }), {
            status: 403,
            headers: {
              'content-type': 'application/json',
              'x-xiu-ban-scope': 'key',
            },
          }),
      },
    )
    expect(banPassResp.status).toBe(403)
    expect(banPassResp.headers.get('x-xiu-ban-scope')).toBe('key')

    const limited1 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer test-key-1234',
          'cf-connecting-ip': '203.0.113.10',
        },
        body: JSON.stringify({
          url: 'https://router-api.xiu.ai/v1/models',
          format: 'anthropic',
          method: 'GET',
        }),
      }),
      {
        maxRequestsPerMinute: 2,
        fetchImpl: async () => Response.json({ data: [] }),
      },
    )
    expect(limited1.status).toBe(200)

    const limited2 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer test-key-1234',
          'cf-connecting-ip': '203.0.113.10',
        },
        body: JSON.stringify({
          url: 'https://router-api.xiu.ai/v1/models',
          format: 'anthropic',
          method: 'GET',
        }),
      }),
      {
        maxRequestsPerMinute: 2,
        fetchImpl: async () => Response.json({ data: [] }),
      },
    )
    expect(limited2.status).toBe(429)
  })

  it('validates pending vs live attestation snapshots and scrubs secrets from exported reports', async () => {
    const pending = createPendingAttestationSnapshot(manifest)
    expect(pending.status).toBe('pending_first_run')
    expect(pending.records).toHaveLength(0)
    expect(isValidAttestationSnapshot(pending)).toBe(true)

    const fakeReport = {
      schema: 'xiuai-api-verify-report-v1' as const,
      createdAt: '2026-12-19T00:00:00.000Z',
      durationMs: 1200,
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        protocol: 'anthropic' as const,
        model: 'claude-sonnet-4-6',
        transportMode: 'direct' as const,
      },
      overallStatus: 'pass' as const,
      circuitBreak: null,
      layer1: {
        status: 'pass' as const,
        protocol: 'anthropic' as const,
        returnedModel: 'claude-sonnet-4-6',
        requestId: 'req_01TESTXYZ',
        checks: [
          {
            id: 'l1-claude-thinking-continuity',
            layer: 'layer1' as const,
            title: 'Anthropic SSE & multi-turn thinking signature continuity',
            status: 'pass' as const,
            summary: 'Captured 3 signature_delta chunk(s) (128 chars)',
            metrics: { signatureChars: 128, ttftMs: 280 },
          },
        ],
        jitter: {
          streamed: true,
          chunkCount: 14,
          ttftMs: 280,
          totalMs: 920,
          intervalP50Ms: 36,
          intervalP95Ms: 74,
          burstRatio: 0.05,
          suspectedBuffered: false,
        },
        differentialDelta: null,
      },
      layer2: {
        status: 'pass' as const,
        mode: 'differential_only' as const,
        checks: [
          {
            id: 'l2-claude-differential',
            layer: 'layer2' as const,
            title: 'Differential token accounting',
            status: 'pass' as const,
            summary: 'Observed input delta +173 tokens',
          },
        ],
      },
      layer3: {
        status: 'pass' as const,
        manualMode: false,
        imageMode: false,
        baseline: pending.dubiasBaseline,
        samples: [],
        sequenceShape: {
          autocorrelation: -0.32,
          smallStepShare: 0.04,
          nearbyPairShare: 0.07,
          modelLike: true,
        },
        anomalousSampleIndexes: [],
        topCandidates: [
          {
            model: 'claude-sonnet-4.6',
            displayName: 'Claude Sonnet 4.6',
            family: 'claude',
            familyName: 'Claude',
            score: 4.2,
            probability: 0.991,
          },
        ],
        openSetGate: {
          decision: 'accepted' as const,
          acceptedModel: 'claude-sonnet-4.6',
          top1Probability: 0.991,
          top2Probability: 0.005,
          rivalRatio: 198,
          claimedInLibrary: true,
          matchedLibraryModel: 'claude-sonnet-4.6',
          confidenceThreshold: 0.75,
          rivalRatioThreshold: 1.65,
          reason: 'Matched claude-sonnet-4.6 with 99.1% confidence',
        },
        checks: [],
      },
      layer4: {
        status: 'pass' as const,
        flagshipAutoDetected: true,
        tierLabel: 'flagship' as const,
        tasks: [
          {
            id: 'state-1',
            kind: 'state_machine' as const,
            title: 'Multi-step pipeline state trace',
            status: 'pass' as const,
            expected: { checksum: 42 },
            actual: { checksum: 42 },
            rawExcerpt: '{"checksum":42}',
            reasoningObserved: true,
            latencyMs: 650,
            summary: 'Matched exact ground truth',
          },
        ],
        checks: [],
      },
      baseline: pending.dubiasBaseline,
    }
    const record = await reportToAttestationRecord(fakeReport)
    expect(record.requestId).toBe('req_01TESTXYZ')
    expect(record.sseChunkCount).toBe(14)
    expect(record.l3Decision).toBe('accepted')
    expect(record.l3TopCandidates[0]?.probability).toBe(0.991)
    expect(record.l4PassedCount).toBe(1)
    expect(record.l4TotalCount).toBe(1)
    expect(record.cliCommand).toContain('--model claude-sonnet-4-6')

    const live = await sealAttestationSnapshot(manifest, [record])
    expect(live.status).toBe('live')
    expect(live.snapshotSha256).toMatch(/^[0-9a-f]{64}$/u)
    expect(isValidAttestationSnapshot(live)).toBe(true)

    const reconstructed = attestationRecordToVerifyReport(record, live)
    expect(reconstructed.layer1?.requestId).toBe('req_01TESTXYZ')
    expect(reconstructed.layer3?.topCandidates[0]?.model).toBe('claude-sonnet-4.6')
    expect(reconstructed.layer4?.tasks).toHaveLength(1)

    const outOfLibReport = {
      ...fakeReport,
      target: { ...fakeReport.target, protocol: 'openai-responses' as const, model: 'gpt-6.1-sol' },
      layer3: {
        ...fakeReport.layer3,
        status: 'skip' as const,
        topCandidates: [],
        openSetGate: {
          ...fakeReport.layer3.openSetGate,
          decision: 'rejected_out_of_library' as const,
          acceptedModel: null,
          claimedInLibrary: false,
          matchedLibraryModel: null,
          reason: 'Model gpt-6.1-sol is not in the 84-model community bank.',
        },
      },
      layer4: null,
    }
    const outOfLibRec = await reportToAttestationRecord(outOfLibReport)
    expect(outOfLibRec.overallStatus).toBe('pass')
    expect(outOfLibRec.l3Decision).toBe('rejected_out_of_library')
    const outOfLibLive = await sealAttestationSnapshot(manifest, [outOfLibRec])
    const outOfLibRoundtrip = attestationRecordToVerifyReport(outOfLibRec, outOfLibLive)
    expect(outOfLibRoundtrip.layer3?.openSetGate.decision).toBe('rejected_out_of_library')

    const syntheticSecret = ['sk', 'ant', 'fixture', '0000111122223333'].join('-')
    const dirtyReport = {
      ...fakeReport,
      circuitBreak: {
        kind: 'ban_scope_block' as const,
        httpStatus: 403,
        message: `Key ${syntheticSecret} leaked in upstream message`,
      },
    }
    const sanitized = await sanitizeReportForExport(dirtyReport, syntheticSecret)
    expect(JSON.stringify(sanitized.report)).not.toContain(syntheticSecret)
    expect(JSON.stringify(sanitized.report)).toContain('[REDACTED]')
  })

  it('merges dual-track Claude attestation records without hiding single-track failures and supports track switching', async () => {
    const pending = createPendingAttestationSnapshot(manifest)
    const ccTrack = stripRecordTracks(
      await reportToAttestationRecord({
        schema: 'xiuai-api-verify-report-v1',
        createdAt: '2026-12-19T08:00:00.000Z',
        durationMs: 2200,
        clientTrack: 'claude-code',
        clientIdentity: 'claude-cli/2.1.347',
        target: {
          baseUrl: 'https://router-api.xiu.ai',
          protocol: 'anthropic',
          model: 'claude-opus-5-5',
          transportMode: 'direct',
        },
        overallStatus: 'pass',
        circuitBreak: null,
        layer1: {
          status: 'pass',
          protocol: 'anthropic',
          returnedModel: 'claude-opus-5-5',
          requestId: 'req_CC_OPUS',
          checks: [
            {
              id: 'l1-claude-code-live',
              layer: 'layer1',
              title: 'Claude Code CLI native SSE & encrypted thinking signature',
              status: 'pass',
              summary: 'Captured 4 signature_delta chunks (988 chars)',
              metrics: {
                signatureChars: 988,
                signatureDeltas: 4,
                clientIdentity: 'claude-cli/2.1.347',
              },
            },
          ],
          jitter: {
            streamed: true,
            chunkCount: 15,
            ttftMs: 260,
            totalMs: 950,
            intervalP50Ms: 32,
            intervalP95Ms: 68,
            burstRatio: 0.04,
            suspectedBuffered: false,
          },
          differentialDelta: null,
        },
        layer2: {
          status: 'skip',
          mode: 'claude_code_builtin',
          checks: [
            {
              id: 'l2-claude-code-builtin-context',
              layer: 'layer2',
              title: 'Tokenizer covered by Standard API track',
              status: 'skip',
              summary: 'Built-in Claude Code context',
            },
          ],
        },
        layer3: null,
        layer4: null,
        baseline: pending.dubiasBaseline,
      }),
    )

    const apiTrackFailed = stripRecordTracks(
      await reportToAttestationRecord({
        schema: 'xiuai-api-verify-report-v1',
        createdAt: '2026-12-19T08:01:00.000Z',
        durationMs: 600,
        clientTrack: 'standard-api',
        clientIdentity: null,
        target: {
          baseUrl: 'https://router-api.xiu.ai',
          protocol: 'anthropic',
          model: 'claude-opus-5-5',
          transportMode: 'direct',
        },
        overallStatus: 'fail',
        circuitBreak: null,
        layer1: {
          status: 'fail',
          protocol: 'anthropic',
          returnedModel: null,
          requestId: 'req_API_OPUS',
          checks: [],
          jitter: null,
          differentialDelta: null,
        },
        layer2: null,
        layer3: null,
        layer4: null,
        baseline: pending.dubiasBaseline,
      }),
    )

    expect(ccTrack.cliCommand).toBe(
      buildCliVerifyCommand(
        'https://router-api.xiu.ai',
        'anthropic',
        'claude-opus-5-5',
        'claude-code',
      ),
    )
    expect(ccTrack.cliCommand).toContain('npx -y github:xiuai-labs/api-verify')
    expect(ccTrack.cliCommand).toContain('--via-claude-code')
    expect(ccTrack.cliCommand).not.toContain('npx @xiuai/api-verify')
    expect(apiTrackFailed.cliCommand).toContain('npx -y github:xiuai-labs/api-verify')
    expect(apiTrackFailed.cliCommand).not.toContain('--via-claude-code')
    expect(apiTrackFailed.cliCommand).not.toContain('npx @xiuai/api-verify')

    expect(aggregateDualTrackStatus('pass', 'pass')).toBe('pass')
    expect(aggregateDualTrackStatus('pass', 'warn')).toBe('warn')
    expect(aggregateDualTrackStatus('pass', 'fail')).toBe('warn')
    expect(aggregateDualTrackStatus('pass', 'aborted')).toBe('warn')
    expect(aggregateDualTrackStatus('fail', 'warn')).toBe('warn')
    expect(aggregateDualTrackStatus('fail', 'fail')).toBe('fail')
    expect(aggregateDualTrackStatus('aborted', 'aborted')).toBe('aborted')
    expect(aggregateDualTrackStatus('pass', null)).toBe('pass')

    const merged = mergeDualTrackAttestationRecord(ccTrack, apiTrackFailed)
    if (!merged) throw new Error('expected merged record')
    expect(merged.clientTrack).toBe('standard-api')
    expect(merged.overallStatus).toBe('warn')
    expect(merged.tracks?.['claude-code']?.overallStatus).toBe('pass')
    expect(merged.tracks?.['standard-api']?.overallStatus).toBe('fail')

    const sealed = await sealAttestationSnapshot(manifest, [merged])
    expect(isValidAttestationSnapshot(sealed)).toBe(true)

    const ccReport = attestationRecordToVerifyReport(merged, sealed, 'claude-code')
    expect(ccReport.clientTrack).toBe('claude-code')
    expect(ccReport.clientIdentity).toBe('claude-cli/2.1.347')
    expect(ccReport.layer1?.requestId).toBe('req_CC_OPUS')
    expect(ccReport.layer2?.mode).toBe('claude_code_builtin')

    const apiReport = attestationRecordToVerifyReport(merged, sealed, 'standard-api')
    expect(apiReport.clientTrack).toBe('standard-api')
    expect(apiReport.overallStatus).toBe('fail')
    expect(apiReport.layer1?.requestId).toBe('req_API_OPUS')

    const ccFailed = { ...ccTrack, overallStatus: 'fail' as const, requestId: 'req_CC_FAIL' }
    const apiPassed = {
      ...apiTrackFailed,
      overallStatus: 'pass' as const,
      requestId: 'req_API_PASS',
    }
    const mergedBestApi = mergeDualTrackAttestationRecord(ccFailed, apiPassed)
    if (!mergedBestApi) throw new Error('expected merged best-api record')
    expect(mergedBestApi.overallStatus).toBe('warn')
    expect(mergedBestApi.clientTrack).toBe('claude-code')
    expect(mergedBestApi.requestId).toBe('req_CC_FAIL')
    expect(mergedBestApi.tracks?.['claude-code']?.overallStatus).toBe('fail')
    expect(mergedBestApi.tracks?.['standard-api']?.overallStatus).toBe('pass')
    expect(preferredTrackForAttestationRecord(mergedBestApi)).toBe('claude-code')

    const mergedBothFailed = mergeDualTrackAttestationRecord(ccFailed, apiTrackFailed)
    expect(mergedBothFailed?.overallStatus).toBe('fail')

    const apiWarn = { ...apiTrackFailed, overallStatus: 'warn' as const, requestId: 'req_API_WARN' }
    const mergedWarnOverFail = mergeDualTrackAttestationRecord(ccFailed, apiWarn)
    expect(mergedWarnOverFail?.overallStatus).toBe('warn')
    expect(mergedWarnOverFail?.clientTrack).toBe('claude-code')
    expect(mergedWarnOverFail?.tracks?.['claude-code']?.overallStatus).toBe('fail')

    const legacyWrapped = {
      ...ccFailed,
      tracks: { 'claude-code': ccFailed, 'standard-api': apiPassed },
    }
    const normalizedLegacy = normalizeDualTrackAttestationRecord(legacyWrapped)
    expect(normalizedLegacy.overallStatus).toBe('warn')
    expect(normalizedLegacy.clientTrack).toBe('claude-code')
    expect(normalizedLegacy.tracks?.['claude-code']?.overallStatus).toBe('fail')

    const batchExport = await sanitizeBatchReportsForExport(
      [ccReport, apiReport],
      { endpoint: 'https://router-api.xiu.ai', scope: 'provider:claude' },
      'sk-secret-batch-key-9999',
    )
    expect(batchExport.schema).toBe('xiuai-api-verify-batch-v1')
    expect(batchExport.total).toBe(2)
    expect(batchExport.passed).toBe(1)
    expect(batchExport.anomaly).toBe(1)
    expect(batchExport.sha256).toMatch(/^[a-f0-9]{64}$/u)

    const ccSkippedL3 = {
      ...ccTrack,
      model: 'claude-sonnet-4-6',
      l3FingerprintStatus: 'skip' as const,
      l3Decision: 'skipped' as const,
      l3Summary:
        'Claude Code CLI injects its official ~22K built-in system prompt and tool definitions, which shifts bare-prompt Dubias fingerprint calibration; bare-prompt model fingerprint attribution is covered independently by the Standard API track.',
      l3TopCandidates: [],
      l3Checks: [
        {
          id: 'l3-claude-code-builtin-context',
          layer: 'layer3' as const,
          title: 'Dubias bare-prompt fingerprint (covered by Standard API track)',
          status: 'skip' as const,
          summary:
            'Claude Code CLI injects its official ~22K built-in system prompt and tool definitions, which shifts bare-prompt Dubias fingerprint calibration; bare-prompt model fingerprint attribution is covered independently by the Standard API track.',
        },
      ],
    }
    const apiPassedWithL3 = {
      ...apiPassed,
      model: 'claude-sonnet-4-6',
      l3FingerprintStatus: 'pass' as const,
      l3Decision: 'accepted' as const,
      l3Summary: 'Matched claude-sonnet-4.6 (95.3%)',
      l3TopCandidates: [
        {
          model: 'claude-sonnet-4.6',
          displayName: 'Claude Sonnet 4.6',
          family: 'claude',
          familyName: 'Claude',
          score: 4.9,
          probability: 0.953,
        },
      ],
    }
    const mergedWithSharedL3 = mergeDualTrackAttestationRecord(ccSkippedL3, apiPassedWithL3)
    if (!mergedWithSharedL3) throw new Error('expected merged shared-l3 record')
    expect(mergedWithSharedL3.overallStatus).toBe('pass')
    expect(mergedWithSharedL3.clientTrack).toBe('standard-api')
    expect(mergedWithSharedL3.l3FingerprintStatus).toBe('pass')
    expect(mergedWithSharedL3.l3TopCandidates[0]?.probability).toBe(0.953)
    expect(mergedWithSharedL3.tracks?.['claude-code']?.l3FingerprintStatus).toBe('skip')
    expect(mergedWithSharedL3.tracks?.['claude-code']?.l3TopCandidates).toHaveLength(0)

    const sealedSharedL3 = await sealAttestationSnapshot(manifest, [mergedWithSharedL3])
    const reconstructedCc = attestationRecordToVerifyReport(
      mergedWithSharedL3,
      sealedSharedL3,
      'claude-code',
    )
    expect(reconstructedCc.layer3?.status).toBe('skip')
    expect(reconstructedCc.layer3?.openSetGate.decision).toBe('skipped')
    expect(reconstructedCc.layer3?.checks[0]?.id).toBe('l3-claude-code-builtin-context')
  })

  it('enforces auth, SHA-256 verification, and public CORS caching on Worker GET/PUT /attestation.json', async () => {
    const kvStore = new Map<string, string>()
    const kv = {
      get: async (key: string) => kvStore.get(key) ?? null,
      put: async (key: string, value: string) => {
        kvStore.set(key, value)
      },
    }
    const writeToken = 'att-write-token-secret-123456'

    const emptyGet = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json'),
      {
        attestationKv: kv,
        attestationWriteToken: writeToken,
      },
    )
    expect(emptyGet.status).toBe(404)

    const pending = createPendingAttestationSnapshot(manifest)
    const rec = await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: '2026-12-19T08:00:00.000Z',
      durationMs: 1200,
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
        transportMode: 'direct',
      },
      overallStatus: 'pass',
      circuitBreak: null,
      layer1: null,
      layer2: null,
      layer3: null,
      layer4: null,
      baseline: pending.dubiasBaseline,
    })
    const live = await sealAttestationSnapshot(manifest, [rec])

    const unauthPut = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: { 'content-type': 'application/json', authorization: 'Bearer wrong-token' },
        body: JSON.stringify(live),
      }),
      { attestationKv: kv, attestationWriteToken: writeToken },
    )
    expect(unauthPut.status).toBe(401)

    const badHashPut = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${writeToken}` },
        body: JSON.stringify({ ...live, snapshotSha256: '0'.repeat(64) }),
      }),
      { attestationKv: kv, attestationWriteToken: writeToken },
    )
    expect(badHashPut.status).toBe(400)

    const okPut = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${writeToken}` },
        body: JSON.stringify(live),
      }),
      { attestationKv: kv, attestationWriteToken: writeToken },
    )
    expect(okPut.status).toBe(200)

    const okGet = await proxyRequest(new Request('https://verify-proxy.xiu.ai/attestation.json'), {
      attestationKv: kv,
      attestationWriteToken: writeToken,
    })
    expect(okGet.status).toBe(200)
    expect(okGet.headers.get('access-control-allow-origin')).toBe('*')
    expect(okGet.headers.get('cache-control')).toContain('max-age=300')
    const readback = (await okGet.json()) as { snapshotSha256: string }
    expect(readback.snapshotSha256).toBe(live.snapshotSha256)
  })
})

describe('Claude Code transparent proxy runner (zero forged headers & offline stub)', () => {
  it('forwards headers and body verbatim without forging, parses SSE signatures, and redacts API keys', async () => {
    const syntheticKey = ['sk', 'ant', 'ccproxy', '999988887777'].join('-')
    let capturedUpstreamHeaders: Record<string, string> = {}
    let capturedUpstreamBody = ''

    const proxy = await startTransparentAnthropicProxy({
      targetBaseUrl: 'https://router-api.xiu.ai',
      apiKey: syntheticKey,
      fetchImpl: async (_url, init) => {
        const hdrs = new Headers(init?.headers)
        capturedUpstreamHeaders = Object.fromEntries(hdrs.entries())
        capturedUpstreamBody = String(init?.body ?? '')
        return sseResponse(
          [
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_cc1', model: 'claude-opus-5-5', usage: { input_tokens: 120 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_cc_live_988' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: 'Verified via transparent proxy.' } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ],
          { 'x-request-id': `req_cc_${syntheticKey}` },
        )
      },
    })

    try {
      const payload = JSON.stringify({
        model: 'claude-opus-5-5',
        stream: true,
        messages: [{ role: 'user', content: 'transparent check' }],
      })
      const resp = await fetch(`${proxy.origin}/v1/messages`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'claude-cli/2.1.347 (external, cli)',
          'x-app': 'cli',
          'anthropic-beta': 'interleaved-thinking-2025-05-14',
          authorization: `Bearer ${syntheticKey}`,
        },
        body: payload,
      })
      expect(resp.status).toBe(200)
      await resp.text()
      await proxy.waitForIdle()

      expect(capturedUpstreamBody).toBe(payload)
      expect(capturedUpstreamHeaders['user-agent']).toBe('claude-cli/2.1.347 (external, cli)')
      expect(capturedUpstreamHeaders['x-app']).toBe('cli')
      expect(capturedUpstreamHeaders['anthropic-beta']).toBe('interleaved-thinking-2025-05-14')
      expect(Object.keys(capturedUpstreamHeaders)).not.toContain('x-xiu-forged')

      expect(proxy.exchanges).toHaveLength(1)
      const ex = proxy.exchanges[0]
      expect(ex?.clientIdentity).toBe('claude-cli/2.1.347')
      expect(ex?.parsed?.thinkingSignatureChars).toBe('sig_cc_live_988'.length)
      expect(ex?.parsed?.requestId).not.toContain(syntheticKey)
      expect(ex?.requestHeaders.authorization).toBe('[REDACTED]')
    } finally {
      await proxy.close()
    }
  })

  it('runs full Claude Code dual-track suite with effort fallback and strict CLI arg/env hygiene', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const args = buildClaudeCliArgs('claude-opus-5-5', 'hello', 'medium')
    expect(args).not.toContain('--bare')
    expect(args).not.toContain('--tools')
    expect(args).toContain('--strict-mcp-config')
    expect(args).toContain('--effort')

    const env = buildClaudeCliEnv('http://127.0.0.1:41234', 'sk-secret-env')
    expect(env.ANTHROPIC_API_KEY).toBeUndefined()
    expect(env.CLAUDE_CODE_SIMPLE).toBeUndefined()
    expect(env.ANTHROPIC_BASE_URL).toBe('http://127.0.0.1:41234')
    expect(env.ANTHROPIC_AUTH_TOKEN).toBe('sk-secret-env')

    const seenSpawns: { args: readonly string[]; hasSimple: boolean; hasApiKey: boolean }[] = []
    let upstreamCall = 0
    const l4Expected = [
      JSON.stringify(generateStateMachineTask(77).expectedAnswer),
      JSON.stringify(generateBoundaryCodeTask(77 + 17).expectedAnswer),
    ]

    const stubSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      seenSpawns.push({
        args: spawnArgs,
        hasSimple: 'CLAUDE_CODE_SIMPLE' in spawnOpts.env,
        hasApiKey: 'ANTHROPIC_API_KEY' in spawnOpts.env,
      })
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const hasEffort = args.includes("--effort");',
        'const prompt = args[args.length - 1] || "";',
        'fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.347 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model: "claude-opus-5-5", stream: true, hasEffort, prompt })',
        '}).then(async (r) => {',
        '  const txt = await r.text();',
        '  if (!r.ok) { process.stderr.write(txt); process.exit(1); }',
        '  const m = txt.match(/"text":"([^"]*)"/g) || [];',
        '  const out = m.map(x => JSON.parse("{" + x + "}").text).join("");',
        '  process.stdout.write(out);',
        '});',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-stub-secret-123456',
      model: 'claude-opus-5-5',
      manifest,
      detector,
      sanitySeed: 77,
      sampleRetries: 0,
      maxRounds: 1,
      spawnImpl: stubSpawn,
      fetchImpl: async (_url, init) => {
        upstreamCall += 1
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          hasEffort?: boolean
          prompt?: string
        }
        if (upstreamCall === 1 && body.hasEffort) {
          return new Response(
            JSON.stringify({ error: { message: 'output_config effort unsupported' } }),
            { status: 400, headers: { 'content-type': 'application/json' } },
          )
        }
        if (upstreamCall === 2) {
          const canary = /CANARY-[0-9A-F]{8}/u.exec(body.prompt ?? '')?.[0] ?? ''
          return sseResponse(
            [
              `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l1_cc', model: 'claude-opus-5-5', usage: { input_tokens: 150 } } })}`,
              `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_real_cc_988chars' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: `Remaining balance is 45. ${canary}` } })}`,
              `data: ${JSON.stringify({ type: 'message_stop' })}`,
            ],
            { 'x-request-id': 'req_cc_live_001' },
          )
        }
        const answer = l4Expected[upstreamCall - 3] ?? '{}'
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_l4_${upstreamCall}`, model: 'claude-opus-5-5' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_l4_cc' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: answer } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    expect(report.clientTrack).toBe('claude-code')
    expect(report.clientIdentity).toBe('claude-cli/2.1.347')
    expect(report.overallStatus).toBe('pass')
    expect(report.layer1?.status).toBe('pass')
    expect(report.layer1?.requestId).toBe('req_cc_live_001')
    expect(report.layer2?.status).toBe('skip')
    expect(report.layer2?.mode).toBe('claude_code_builtin')
    expect(report.layer3?.status).toBe('skip')
    expect(report.layer3?.openSetGate.decision).toBe('skipped')
    expect(report.layer3?.checks[0]?.id).toBe('l3-claude-code-builtin-context')
    expect(report.layer3?.openSetGate.reason).toContain('~22K')
    expect(report.layer4?.status).toBe('pass')
    expect(report.layer4?.tasks).toHaveLength(2)
    expect(seenSpawns.every((s) => !s.hasSimple && !s.hasApiKey)).toBe(true)
    expect(seenSpawns[0]?.args).toContain('--effort')
    expect(seenSpawns[0]?.args).toContain('high')
    expect(seenSpawns[1]?.args).not.toContain('--effort')
    expect(upstreamCall).toBe(4)

    let optInL3Calls = 0
    const explicitL3Report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-stub-secret-123456',
      model: 'claude-opus-5-5',
      manifest,
      detector,
      sampleRetries: 0,
      maxRounds: 1,
      layers: { layer1: false, layer2: false, layer3: true, layer4: false },
      spawnImpl: stubSpawn,
      fetchImpl: async () => {
        optInL3Calls += 1
        const nums = buildLlmLikeNumbers(300 + optInL3Calls * 13, 305)
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_l3_${optInL3Calls}`, model: 'claude-opus-5-5' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: nums } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })
    expect(optInL3Calls).toBe(3)
    expect(explicitL3Report.layer3?.samples).toHaveLength(3)
  })

  it('defaults CC track L1 and L4 to --effort high, retries L1 once if signature is omitted, and falls back to stdout Markdown JSON', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const l4Specs = [generateStateMachineTask(91), generateBoundaryCodeTask(91 + 17)]
    const seenEfforts: (string | null)[] = []
    let l1Attempt = 0
    let l4Attempt = 0

    const stubSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const effortIdx = spawnArgs.indexOf('--effort')
      const effortVal = effortIdx >= 0 ? (spawnArgs[effortIdx + 1] ?? null) : null
      seenEfforts.push(effortVal)
      const prompt = spawnArgs[spawnArgs.length - 1] ?? ''
      const isL4 =
        prompt.includes('usage-billing worker') ||
        prompt.includes('executing the JavaScript snippet')

      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const effortIdx = args.indexOf("--effort");',
        'const effort = effortIdx >= 0 ? args[effortIdx + 1] : null;',
        'const prompt = args[args.length - 1] || "";',
        'const overrideStdout = process.env.XIU_TEST_OVERRIDE_STDOUT || "";',
        'fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.347 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model: "claude-opus-4-6", stream: true, effort, prompt })',
        '}).then(async (r) => {',
        '  const txt = await r.text();',
        '  if (!r.ok) { process.stderr.write(txt); process.exit(1); }',
        '  if (overrideStdout) { process.stdout.write(overrideStdout); return; }',
        '  const m = txt.match(/"text":"([^"]*)"/g) || [];',
        '  const out = m.map(x => JSON.parse("{" + x + "}").text).join("");',
        '  process.stdout.write(out);',
        '});',
      ].join('')

      const envCopy = { ...spawnOpts.env }
      if (isL4) {
        const idx = l4Attempt
        l4Attempt += 1
        const expected = l4Specs[idx]?.expectedAnswer
        if (idx === 0 && expected) {
          envCopy.XIU_TEST_OVERRIDE_STDOUT = `Computed trace cleanly.\nFinal answer: **${JSON.stringify(expected)}**`
        }
      }
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], {
        ...spawnOpts,
        env: envCopy,
      })
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-high-retry-secret',
      model: 'claude-opus-4-6',
      manifest,
      detector,
      sanitySeed: 91,
      sampleRetries: 0,
      maxRounds: 1,
      layers: { layer1: true, layer2: true, layer3: false, layer4: true },
      spawnImpl: stubSpawn,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          effort?: string | null
          prompt?: string
        }
        const prompt = body.prompt ?? ''
        if (prompt.includes('CANARY-')) {
          l1Attempt += 1
          const canary = /CANARY-[0-9A-F]{8}/u.exec(prompt)?.[0] ?? ''
          if (l1Attempt === 1) {
            return sseResponse([
              `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_cc_med', model: 'claude-opus-4-6', usage: { input_tokens: 110 } } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `Balance 45. ${canary}` } })}`,
              `data: ${JSON.stringify({ type: 'message_stop' })}`,
            ])
          }
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_cc_high', model: 'claude-opus-4-6', usage: { input_tokens: 110 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_cc_high_recovered_1200' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: `Balance 45. ${canary}` } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        if (prompt.includes('usage-billing worker')) {
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_0', model: 'claude-opus-4-6' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_l4_0' } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        const task2Answer = `\`${JSON.stringify(l4Specs[1]?.expectedAnswer ?? {})}\``
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_1', model: 'claude-opus-4-6' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig_l4_1' } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: task2Answer } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    expect(report.layer1?.status).toBe('pass')
    expect(
      report.layer1?.checks.find((c) => c.id === 'l1-claude-code-live')?.metrics?.effortLevel,
    ).toBe('high')
    expect(report.layer3?.status).toBe('skip')
    expect(report.layer4?.status).toBe('pass')
    expect(report.layer4?.tasks.every((t) => t.status === 'pass')).toBe(true)
    expect(seenEfforts).toEqual(['high', 'high', 'high', 'high'])
  })

  it('enforces per-run /v1/messages ceiling and stops consecutive 0-token retry loops locally without forwarding upstream', async () => {
    expect(DEFAULT_MAX_MESSAGES_REQUESTS_PER_RUN).toBe(5)
    expect(DEFAULT_MAX_CONSECUTIVE_ZERO_OUTPUT).toBe(2)

    const limitEvents: LocalProxyGuardEvent[] = []
    let upstreamMessagesCalls = 0
    let upstreamCountTokensCalls = 0

    const limitProxy = await startTransparentAnthropicProxy({
      targetBaseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-limit-test',
      onLocalGuardTriggered: (event) => {
        limitEvents.push(event)
      },
      fetchImpl: async (url) => {
        if (String(url).includes('/count_tokens')) {
          upstreamCountTokensCalls += 1
          return Response.json({ input_tokens: 42 })
        }
        upstreamMessagesCalls += 1
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_lim_${upstreamMessagesCalls}`, model: 'claude-sonnet-5-5', usage: { input_tokens: 60 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: `Reply #${upstreamMessagesCalls}` } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 12 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    try {
      const countResp = await fetch(`${limitProxy.origin}/v1/messages/count_tokens`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'claude-sonnet-5-5', messages: [] }),
      })
      expect(countResp.status).toBe(200)
      await countResp.text()

      for (let i = 0; i < 5; i += 1) {
        const resp = await fetch(`${limitProxy.origin}/v1/messages`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model: 'claude-sonnet-5-5', stream: true, messages: [] }),
        })
        expect(resp.status).toBe(200)
        await resp.text()
      }

      const blocked6 = await fetch(`${limitProxy.origin}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'claude-sonnet-5-5', stream: true, messages: [] }),
      })
      expect(blocked6.status).toBe(429)
      expect(blocked6.headers.get('x-xiu-local-guard')).toBe('messages_limit')
      expect(blocked6.headers.get('x-xiu-ban-scope')).toBeNull()
      await blocked6.text()
      await limitProxy.waitForIdle()

      expect(upstreamCountTokensCalls).toBe(1)
      expect(upstreamMessagesCalls).toBe(5)
      expect(limitEvents).toHaveLength(1)
      expect(limitEvents[0]?.reason).toBe('messages_limit')

      limitProxy.clearExchanges()
      const afterReset = await fetch(`${limitProxy.origin}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'claude-sonnet-5-5', stream: true, messages: [] }),
      })
      expect(afterReset.status).toBe(200)
      await afterReset.text()
      await limitProxy.waitForIdle()
      expect(upstreamMessagesCalls).toBe(6)
    } finally {
      await limitProxy.close()
    }

    const emptyEvents: LocalProxyGuardEvent[] = []
    let zeroUpstreamCalls = 0
    const emptyLoopProxy = await startTransparentAnthropicProxy({
      targetBaseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-empty-test',
      onLocalGuardTriggered: (event) => {
        emptyEvents.push(event)
      },
      fetchImpl: async () => {
        zeroUpstreamCalls += 1
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_zero_${zeroUpstreamCalls}`, model: 'claude-sonnet-5-5', usage: { input_tokens: 90, output_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 0 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    try {
      for (let i = 0; i < 2; i += 1) {
        const resp = await fetch(`${emptyLoopProxy.origin}/v1/messages`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model: 'claude-sonnet-5-5', stream: true, messages: [] }),
        })
        expect(resp.status).toBe(200)
        await resp.text()
      }
      await emptyLoopProxy.waitForIdle()
      expect(emptyEvents).toHaveLength(1)
      expect(emptyEvents[0]?.reason).toBe('consecutive_zero_output')

      const blocked3 = await fetch(`${emptyLoopProxy.origin}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model: 'claude-sonnet-5-5', stream: true, messages: [] }),
      })
      expect(blocked3.status).toBe(429)
      expect(blocked3.headers.get('x-xiu-local-guard')).toBe('consecutive_zero_output')
      await blocked3.text()
      await emptyLoopProxy.waitForIdle()
      expect(zeroUpstreamCalls).toBe(2)
    } finally {
      await emptyLoopProxy.close()
    }
  })

  it('terminates a runaway Claude CLI subprocess on both consecutive 0-token loops and /v1/messages hard cap', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const makeLoopingCliSpawn = (
      attempts: number,
    ): Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] => {
      return (_cmd, spawnArgs, spawnOpts) => {
        const script = [
          'const base = process.env.ANTHROPIC_BASE_URL;',
          'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
          `const total = ${attempts};`,
          '(async () => {',
          '  for (let i = 0; i < total; i += 1) {',
          '    const r = await fetch(base + "/v1/messages", {',
          '      method: "POST",',
          '      headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
          '      body: JSON.stringify({ model: "claude-sonnet-5-5", stream: true, attempt: i + 1 })',
          '    });',
          '    await r.text();',
          '    await new Promise((res) => setTimeout(res, 25));',
          '  }',
          '})();',
        ].join('')
        return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
      }
    }

    let emptyUpstreamCalls = 0
    const emptyLoopReport = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-runaway-empty',
      model: 'claude-sonnet-5-5',
      manifest,
      detector,
      layers: { layer1: true, layer2: false, layer3: false, layer4: false },
      spawnImpl: makeLoopingCliSpawn(10),
      fetchImpl: async () => {
        emptyUpstreamCalls += 1
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_empty_${emptyUpstreamCalls}`, model: 'claude-sonnet-5-5', usage: { input_tokens: 100, output_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 0 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })
    expect(emptyUpstreamCalls).toBe(2)
    expect(emptyLoopReport.overallStatus).toBe('fail')
    expect(emptyLoopReport.circuitBreak).toBeNull()
    expect(emptyLoopReport.layer1?.status).toBe('fail')
    expect(emptyLoopReport.layer1?.checks[0]?.summary).toContain('0-token')

    let errorLoopUpstreamCalls = 0
    const hardCapReport = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-runaway-cap',
      model: 'claude-sonnet-5-5',
      manifest,
      detector,
      layers: { layer1: true, layer2: false, layer3: false, layer4: false },
      spawnImpl: makeLoopingCliSpawn(10),
      fetchImpl: async () => {
        errorLoopUpstreamCalls += 1
        return new Response(JSON.stringify({ error: { message: 'transient upstream failure' } }), {
          status: 500,
          headers: { 'content-type': 'application/json' },
        })
      },
    })
    expect(errorLoopUpstreamCalls).toBe(5)
    expect(hardCapReport.overallStatus).toBe('fail')
    expect(hardCapReport.circuitBreak).toBeNull()
    expect(hardCapReport.layer1?.status).toBe('fail')
    expect(hardCapReport.layer1?.checks[0]?.summary).toContain('max 5')
  })

  it('reports an upstream safety refusal as a warning, stops Claude CLI retries after the first refusal, and never retries refused L4 tasks', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const retryingCliSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        '(async () => {',
        '  for (let i = 0; i < 3; i += 1) {',
        '    const r = await fetch(base + "/v1/messages", {',
        '      method: "POST",',
        '      headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, sdk-cli)", "authorization": "Bearer " + tok },',
        '      body: JSON.stringify({ model: "claude-sonnet-5-5", stream: true, attempt: i + 1 })',
        '    });',
        '    await r.text();',
        '  }',
        '})();',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    let upstreamCalls = 0
    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-refusal',
      model: 'claude-sonnet-5-5',
      manifest,
      detector,
      layers: { layer1: true, layer2: false, layer3: false, layer4: true },
      l4RetryDelayMs: 0,
      spawnImpl: retryingCliSpawn,
      fetchImpl: async () => {
        upstreamCalls += 1
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_refusal_${upstreamCalls}`, model: 'claude-sonnet-5-5', usage: { input_tokens: 2, output_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'frontier_llm', explanation: 'This request was blocked by our safety classifiers.' } }, usage: { output_tokens: 0 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    expect(upstreamCalls).toBe(3)
    expect(report.overallStatus).not.toBe('fail')
    expect(report.layer1?.checks[0]?.status).toBe('warn')
    expect(report.layer1?.checks[0]?.summary).toContain('category=frontier_llm')
    expect(report.layer4?.status).toBe('warn')
    expect(report.layer4?.tasks.map((t) => t.status)).toEqual(['warn', 'warn'])
  })

  it('grades a Standard API L4 task refused by the upstream safety classifier as a warning, not a wrong answer', async () => {
    const answer = JSON.stringify(generateBoundaryCodeTask(7 + 17).expectedAnswer)
    let call = 0
    const transport: VerifyTransport = async () => {
      call += 1
      if (call === 1) {
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_r', model: 'claude-sonnet-5-5', usage: { input_tokens: 2, output_tokens: 0 } } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'frontier_llm', explanation: null } }, usage: { output_tokens: 0 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      }
      return sseResponse([
        `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_ok', model: 'claude-sonnet-5-5', usage: { input_tokens: 50, output_tokens: 0 } } })}`,
        `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}`,
        `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: answer } })}`,
        `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 30 } })}`,
        `data: ${JSON.stringify({ type: 'message_stop' })}`,
      ])
    }

    const l4 = await runLayer4Sanity(
      {
        baseUrl: 'https://router-api.xiu.ai',
        apiKey: 'test-key-1234',
        protocol: 'anthropic',
        model: 'claude-sonnet-5-5',
      },
      transport,
      { includeNeedle16k: false, seed: 7 },
    )
    expect(l4.tasks.map((t) => t.status)).toEqual(['warn', 'pass'])
    expect(l4.tasks[0]?.summary).toContain('category=frontier_llm')
    expect(l4.status).toBe('warn')
  })

  it('retries Claude Code L4 once on transient HTTP 502 or local proxy guard and passes on recovery', async () => {
    expect(DEFAULT_CC_L4_RETRY_DELAY_MS).toBe(5_000)

    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const l4Specs = [generateStateMachineTask(314), generateBoundaryCodeTask(314 + 17)]
    let task1Calls = 0
    let task2Calls = 0

    const ccL4Spawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const prompt = args[args.length - 1] || "";',
        '(async () => {',
        '  for (let attempt = 0; attempt < 2; attempt += 1) {',
        '    const r = await fetch(base + "/v1/messages", {',
        '      method: "POST",',
        '      headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
        '      body: JSON.stringify({ model: "claude-opus-4-6", stream: true, prompt })',
        '    });',
        '    const txt = await r.text();',
        '    if (!r.ok) { process.stdout.write("API Error: " + r.status); process.stderr.write(txt); process.exit(1); }',
        '    const m = txt.match(/"text":"((?:\\\\.|[^"\\\\])*)"/g) || [];',
        '    const out = m.map(x => JSON.parse("{" + x + "}").text).join("");',
        '    if (out.trim().length > 0) { process.stdout.write(out); return; }',
        '  }',
        '  process.exit(1);',
        '})();',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-l4-retry-secret',
      model: 'claude-opus-4-6',
      manifest,
      detector,
      sanitySeed: 314,
      l4RetryDelayMs: 0,
      layers: { layer1: false, layer2: false, layer3: false, layer4: true },
      spawnImpl: ccL4Spawn,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as { prompt?: string }
        const prompt = body.prompt ?? ''
        if (prompt.includes('usage-billing worker')) {
          task1Calls += 1
          if (task1Calls === 1) {
            return new Response(
              JSON.stringify({ error: { message: 'upstream 502 bad gateway' } }),
              { status: 502, headers: { 'content-type': 'application/json' } },
            )
          }
          const ans = `Trace complete.\n${JSON.stringify(l4Specs[0]?.expectedAnswer ?? {})}`
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_t1_ok', model: 'claude-opus-4-6', usage: { input_tokens: 100 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: ans } })}`,
            `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 24 } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        task2Calls += 1
        if (task2Calls <= 2) {
          return sseResponse([
            `data: ${JSON.stringify({ type: 'message_start', message: { id: `msg_l4_t2_zero_${task2Calls}`, model: 'claude-opus-4-6', usage: { input_tokens: 100 } } })}`,
            `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 0 } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ])
        }
        const ans2 = JSON.stringify(l4Specs[1]?.expectedAnswer ?? {})
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_t2_ok', model: 'claude-opus-4-6', usage: { input_tokens: 100 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: ans2 } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 20 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    expect(task1Calls).toBe(2)
    expect(task2Calls).toBe(3)
    expect(report.overallStatus).toBe('pass')
    expect(report.layer4?.status).toBe('pass')
    expect(report.layer4?.tasks.every((t) => t.status === 'pass')).toBe(true)
  })

  it('reports Execution error on consecutive Claude Code L4 502 failures and never retries HTTP 403', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    let task1Calls = 0
    let task2Calls = 0

    const singleReqSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const prompt = args[args.length - 1] || "";',
        'fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model: "claude-opus-4-6", stream: true, prompt })',
        '}).then(async (r) => {',
        '  const txt = await r.text();',
        '  if (!r.ok) { process.stdout.write("API Error: " + r.status); process.stderr.write(txt); process.exit(1); }',
        '  process.stdout.write(txt);',
        '});',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-l4-502-secret',
      model: 'claude-opus-4-6',
      manifest,
      detector,
      sanitySeed: 512,
      l4RetryDelayMs: 0,
      layers: { layer1: false, layer2: false, layer3: false, layer4: true },
      spawnImpl: singleReqSpawn,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as { prompt?: string }
        const prompt = body.prompt ?? ''
        if (prompt.includes('usage-billing worker')) {
          task1Calls += 1
          return new Response(
            JSON.stringify({ error: { message: 'upstream gateway timeout 502' } }),
            {
              status: 502,
              headers: { 'content-type': 'application/json' },
            },
          )
        }
        task2Calls += 1
        return new Response(JSON.stringify({ error: { message: 'model quota forbidden' } }), {
          status: 403,
          headers: { 'content-type': 'application/json' },
        })
      },
    })

    expect(task1Calls).toBe(2)
    expect(task2Calls).toBe(1)
    expect(report.overallStatus).toBe('fail')
    expect(report.layer4?.status).toBe('fail')
    expect(report.layer4?.tasks[0]?.summary).toContain('Execution error')
    expect(report.layer4?.tasks[0]?.summary).toContain('HTTP 502')
    expect(report.layer4?.tasks[0]?.summary).not.toContain('did not return a valid JSON')
    expect(report.layer4?.tasks[1]?.summary).toContain('Execution error')
    expect(report.layer4?.tasks[1]?.summary).toContain('HTTP 403')
  })

  it('aborts Claude Code L4 immediately without retrying on CircuitBreakError', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    let upstreamCalls = 0

    const singleReqSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const prompt = args[args.length - 1] || "";',
        'fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model: "claude-opus-4-6", stream: true, prompt })',
        '}).then(async (r) => {',
        '  const txt = await r.text();',
        '  if (!r.ok) { process.stderr.write(txt); process.exit(1); }',
        '  process.stdout.write(txt);',
        '});',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-l4-breaker-secret',
      model: 'claude-opus-4-6',
      manifest,
      detector,
      sanitySeed: 618,
      l4RetryDelayMs: 0,
      layers: { layer1: false, layer2: false, layer3: false, layer4: true },
      spawnImpl: singleReqSpawn,
      fetchImpl: async () => {
        upstreamCalls += 1
        return new Response(JSON.stringify({ error: { message: 'ban scope active' } }), {
          status: 429,
          headers: {
            'content-type': 'application/json',
            'x-xiu-ban-scope': 'claude_family',
          },
        })
      },
    })

    expect(upstreamCalls).toBe(1)
    expect(report.overallStatus).toBe('aborted')
    expect(report.circuitBreak?.kind).toBe('ban_scope_block')
    expect(report.layer4).toBeNull()
  })

  it('treats non-zero CLI exit with no HTTP exchange as Execution error and never retries an HTTP 200 wrong L4 answer', async () => {
    const { detector } = await decodeCompressedDetector(
      detectorGz,
      manifest.detector.detector_sha256,
    )
    const l4Specs = [generateStateMachineTask(707), generateBoundaryCodeTask(707 + 17)]
    let task1Spawns = 0
    let task2Spawns = 0
    let task2UpstreamCalls = 0

    const mixedSpawn: Parameters<typeof runClaudeCodeVerificationSuite>[0]['spawnImpl'] = (
      _cmd,
      spawnArgs,
      spawnOpts,
    ) => {
      const prompt = spawnArgs[spawnArgs.length - 1] ?? ''
      if (prompt.includes('usage-billing worker')) {
        task1Spawns += 1
        return spawn(
          process.execPath,
          ['-e', 'process.stdout.write("CLI bootstrap failure"); process.exit(2);'],
          spawnOpts,
        )
      }
      task2Spawns += 1
      const script = [
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const args = process.argv.slice(1);',
        'const prompt = args[args.length - 1] || "";',
        'fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model: "claude-opus-4-6", stream: true, prompt })',
        '}).then(async (r) => {',
        '  const txt = await r.text();',
        '  if (!r.ok) { process.stderr.write(txt); process.exit(1); }',
        '  const m = txt.match(/"text":"((?:\\\\.|[^"\\\\])*)"/g) || [];',
        '  const out = m.map(x => JSON.parse("{" + x + "}").text).join("");',
        '  process.stdout.write(out);',
        '});',
      ].join('')
      return spawn(process.execPath, ['-e', script, '--', ...spawnArgs], spawnOpts)
    }

    const wrongCodeAnswer = {
      ...(l4Specs[1]?.expectedAnswer ?? {}),
      lastIdx: Number(l4Specs[1]?.expectedAnswer.lastIdx ?? 0) + 99,
    }

    const report = await runClaudeCodeVerificationSuite({
      baseUrl: 'https://router-api.xiu.ai',
      apiKey: 'sk-cc-l4-no-retry-wrong-answer',
      model: 'claude-opus-4-6',
      manifest,
      detector,
      sanitySeed: 707,
      l4RetryDelayMs: 0,
      layers: { layer1: false, layer2: false, layer3: false, layer4: true },
      spawnImpl: mixedSpawn,
      fetchImpl: async () => {
        task2UpstreamCalls += 1
        return sseResponse([
          `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_l4_wrong', model: 'claude-opus-4-6', usage: { input_tokens: 100 } } })}`,
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: JSON.stringify(wrongCodeAnswer) } })}`,
          `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 18 } })}`,
          `data: ${JSON.stringify({ type: 'message_stop' })}`,
        ])
      },
    })

    expect(task1Spawns).toBe(2)
    expect(task2Spawns).toBe(1)
    expect(task2UpstreamCalls).toBe(1)
    expect(report.overallStatus).toBe('fail')
    expect(report.layer4?.tasks[0]?.summary).toContain('Execution error (CLI exit 2')
    expect(report.layer4?.tasks[0]?.summary).toContain('CLI bootstrap failure')
    expect(report.layer4?.tasks[0]?.summary).not.toContain('did not return a valid JSON')
    expect(report.layer4?.tasks[1]?.status).toBe('fail')
    expect(report.layer4?.tasks[1]?.summary).toContain('Mismatch:')
  })
})

describe('Attestation cron publish quality guard, Claude throttling & lane circuit-break halt', () => {
  const makeTrack = async (
    model: string,
    protocol: 'anthropic' | 'openai-responses' | 'openai-chat' | 'gemini',
    clientTrack: 'claude-code' | 'standard-api',
    overallStatus: 'pass' | 'warn' | 'fail' | 'aborted',
  ) =>
    stripRecordTracks(
      await reportToAttestationRecord({
        schema: 'xiuai-api-verify-report-v1',
        createdAt: '2026-12-20T01:00:00.000Z',
        durationMs: 420,
        clientTrack,
        clientIdentity: clientTrack === 'claude-code' ? 'claude-cli/2.1.353' : null,
        target: {
          baseUrl: 'https://router-api.xiu.ai',
          protocol,
          model,
          transportMode: 'direct',
        },
        overallStatus,
        circuitBreak:
          overallStatus === 'aborted'
            ? {
                kind: 'ban_scope_block',
                httpStatus: 429,
                banScope: 'claude_family',
                message: 'Circuit breaker triggered (X-Xiu-Ban-Scope: claude_family)',
              }
            : null,
        layer1: {
          status: overallStatus,
          protocol,
          returnedModel: overallStatus === 'pass' ? model : null,
          requestId: `req_${model}_${clientTrack}`,
          checks: [],
          jitter: null,
          differentialDelta: null,
        },
        layer2: null,
        layer3: null,
        layer4: null,
        baseline: createPendingAttestationSnapshot(manifest).dubiasBaseline,
      }),
    )

  it('blocks KV PUT overwrite when any record or sub-track is aborted unless --allow-aborted-publish is set', async () => {
    const healthyGpt = await makeTrack('gpt-6-sol', 'openai-responses', 'standard-api', 'pass')
    const claudePassCc = await makeTrack('claude-opus-5-5', 'anthropic', 'claude-code', 'pass')
    const claudeAbortedApi = await makeTrack(
      'claude-opus-5-5',
      'anthropic',
      'standard-api',
      'aborted',
    )
    const partialAbortedMerged = mergeDualTrackAttestationRecord(claudePassCc, claudeAbortedApi)
    if (!partialAbortedMerged) throw new Error('expected merged record')
    expect(partialAbortedMerged.overallStatus).toBe('warn')
    expect(partialAbortedMerged.tracks?.['standard-api']?.overallStatus).toBe('aborted')

    const fullAbortedClaude = await makeTrack(
      'claude-sonnet-5-5',
      'anthropic',
      'claude-code',
      'aborted',
    )
    const orderedRecords = [healthyGpt, partialAbortedMerged, fullAbortedClaude]

    const abortedList = collectAbortedAttestationModels(orderedRecords)
    expect(abortedList.map((a) => a.model)).toEqual(['claude-opus-5-5', 'claude-sonnet-5-5'])

    const guard = evaluatePublishQualityGuard(orderedRecords)
    expect(guard.allowed).toBe(false)
    expect(guard.abortedCount).toBe(2)
    expect(guard.diagnostic).toContain('claude-opus-5-5')
    expect(guard.diagnostic).toContain('claude-sonnet-5-5')

    const snapshot = await sealAttestationSnapshot(manifest, orderedRecords)
    let fetchCalls = 0
    const stderrLogs: string[] = []
    const blocked = await publishWithQualityGuard({
      orderedRecords,
      snapshot,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken: 'write-token-secret',
      allowAbortedPublish: false,
      fetchImpl: async () => {
        fetchCalls += 1
        return new Response('ok', { status: 200 })
      },
      stderr: (msg) => {
        stderrLogs.push(msg)
      },
    })
    expect(blocked.published).toBe(false)
    expect(blocked.exitCode).toBe(1)
    expect(fetchCalls).toBe(0)
    expect(stderrLogs.join('')).toContain('claude-opus-5-5')
    expect(stderrLogs.join('')).toContain('claude-sonnet-5-5')

    const methods: string[] = []
    let storedSnapshot: string | null = null
    const overrideResult = await publishWithQualityGuard({
      orderedRecords,
      snapshot,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken: 'write-token-secret',
      allowAbortedPublish: true,
      fetchImpl: async (_url, init) => {
        methods.push(init?.method ?? 'GET')
        if (init?.method === 'PUT') {
          storedSnapshot = String(init.body ?? '')
          return new Response('ok', { status: 200 })
        }
        if (!storedSnapshot) {
          return new Response(JSON.stringify({ error: { message: 'Not found' } }), {
            status: 404,
            headers: { 'content-type': 'application/json' },
          })
        }
        return new Response(storedSnapshot, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      },
      stdout: () => {},
      stderr: () => {},
    })
    expect(overrideResult.published).toBe(true)
    expect(overrideResult.exitCode).toBe(0)
    expect(methods).toEqual(['GET', 'PUT', 'GET'])
  })

  it('applies gentler 18s-28s throttling to Claude lane and halts remaining Claude requests immediately upon aborted', async () => {
    expect(DEFAULT_CLAUDE_DELAY_MS).toBe(18000)
    expect(DEFAULT_CLAUDE_JITTER_MS).toBe(10000)
    expect(DEFAULT_INTER_MODEL_DELAY_MS).toBe(4500)
    expect(DEFAULT_INTER_MODEL_JITTER_MS).toBe(3500)

    expect(computeLaneDelayMs('claude', {}, () => 0)).toBe(18000)
    expect(computeLaneDelayMs('claude', {}, () => 0.999999)).toBe(28000)
    expect(computeLaneDelayMs('openai', {}, () => 0)).toBe(4500)
    expect(computeLaneDelayMs('gemini', {}, () => 0.999999)).toBe(8000)
    expect(computeLaneDelayMs('claude', { claudeDelayMs: 0, claudeJitterMs: 0 }, () => 0.5)).toBe(0)

    const items = [
      { protocol: 'anthropic' as const, model: 'claude-opus-5-5' },
      { protocol: 'anthropic' as const, model: 'claude-sonnet-5-5' },
      { protocol: 'anthropic' as const, model: 'claude-opus-4-6' },
      { protocol: 'anthropic' as const, model: 'claude-haiku-4-5' },
    ]
    const executedCalls: string[] = []
    const gapCalls: string[] = []
    const resultsByKey = new Map()

    await runProviderLane({
      laneName: 'claude',
      items,
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'both',
      claudeCliAvailable: true,
      existingRecords: new Map(),
      resultsByKey,
      waitLaneGap: async (laneName) => {
        gapCalls.push(laneName)
      },
      log: () => {},
      runClaudeCodeTrack: async (_lane, item) => {
        executedCalls.push(`cc:${item.model}`)
        return makeTrack(
          item.model,
          item.protocol,
          'claude-code',
          item.model === 'claude-sonnet-5-5' ? 'aborted' : 'pass',
        )
      },
      runStandardApiTrack: async (_lane, item) => {
        executedCalls.push(`api:${item.model}`)
        return makeTrack(item.model, item.protocol, 'standard-api', 'pass')
      },
    })

    expect(executedCalls).toEqual([
      'cc:claude-opus-5-5',
      'api:claude-opus-5-5',
      'cc:claude-sonnet-5-5',
    ])
    expect(gapCalls).toEqual(['claude', 'claude'])

    const ordered = items
      .map((item) => resultsByKey.get(`${item.protocol}:${item.model}`))
      .filter((r): r is NonNullable<typeof r> => Boolean(r))
    expect(ordered).toHaveLength(4)
    expect(ordered[0]?.overallStatus).toBe('pass')
    expect(ordered[1]?.overallStatus).toBe('aborted')
    expect(ordered[1]?.tracks?.['standard-api']?.overallStatus).toBe('aborted')
    expect(ordered[2]?.overallStatus).toBe('aborted')
    expect(ordered[3]?.overallStatus).toBe('aborted')

    const sealed = await sealAttestationSnapshot(manifest, ordered)
    expect(isValidAttestationSnapshot(sealed)).toBe(true)

    let putAttempts = 0
    const publishOutcome = await publishWithQualityGuard({
      orderedRecords: ordered,
      snapshot: sealed,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken: 'write-token-secret',
      fetchImpl: async () => {
        putAttempts += 1
        return new Response('ok', { status: 200 })
      },
      stderr: () => {},
    })
    expect(publishOutcome.published).toBe(false)
    expect(publishOutcome.exitCode).toBe(1)
    expect(publishOutcome.guard.abortedCount).toBe(3)
    expect(putAttempts).toBe(0)

    const apiAbortCalls: string[] = []
    const apiAbortResults = new Map()
    await runProviderLane({
      laneName: 'claude',
      items: items.slice(0, 3),
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'both',
      claudeCliAvailable: true,
      existingRecords: new Map(),
      resultsByKey: apiAbortResults,
      waitLaneGap: async () => {},
      log: () => {},
      runClaudeCodeTrack: async (_lane, item) => {
        apiAbortCalls.push(`cc:${item.model}`)
        return makeTrack(item.model, item.protocol, 'claude-code', 'pass')
      },
      runStandardApiTrack: async (_lane, item) => {
        apiAbortCalls.push(`api:${item.model}`)
        return makeTrack(
          item.model,
          item.protocol,
          'standard-api',
          item.model === 'claude-opus-5-5' ? 'aborted' : 'pass',
        )
      },
    })
    expect(apiAbortCalls).toEqual(['cc:claude-opus-5-5', 'api:claude-opus-5-5'])
    const apiAbortOrdered = items
      .slice(0, 3)
      .map((item) => apiAbortResults.get(`${item.protocol}:${item.model}`))
      .filter((r): r is NonNullable<typeof r> => Boolean(r))
    expect(collectAbortedAttestationModels(apiAbortOrdered)).toHaveLength(3)
  })

  it('runs attestation-cron CLI end-to-end: halts Claude lane on X-Xiu-Ban-Scope, writes local artifact, blocks KV PUT, and exits non-zero', async () => {
    const upstreamRequests: string[] = []
    let publishPutCount = 0

    const mockServer = createServer((req, res) => {
      const reqUrl = req.url ?? '/'
      const reqPath = new URL(reqUrl, 'http://127.0.0.1').pathname
      if (reqPath === '/attestation.json' && req.method === 'PUT') {
        publishPutCount += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      upstreamRequests.push(`${req.method ?? 'GET'} ${reqUrl}`)
      res.writeHead(429, {
        'content-type': 'application/json',
        'x-xiu-ban-scope': 'claude_family',
      })
      res.end(JSON.stringify({ error: { message: 'Temporary Claude family ban active' } }))
    })

    await new Promise<void>((resolveReady, rejectReady) => {
      mockServer.once('error', rejectReady)
      mockServer.listen(0, '127.0.0.1', () => {
        mockServer.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'xiuai-cron-guard-'))
    const outPath = join(tempDir, 'attestation-out.json')
    const { port } = mockServer.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`

    try {
      const cliResult = await new Promise<{
        readonly exitCode: number | null
        readonly stdout: string
        readonly stderr: string
      }>((resolveCli, rejectCli) => {
        const child = spawn(
          process.execPath,
          [
            join(PACKAGE_ROOT, 'scripts', 'attestation-cron.mjs'),
            '--base-url',
            origin,
            '--publish-url',
            `${origin}/attestation.json`,
            '--claude-tracks',
            'api',
            '--targets',
            'anthropic:claude-opus-5-5,anthropic:claude-sonnet-5-5,anthropic:claude-opus-4-6',
            '--allow-partial-overwrite',
            '--claude-delay-ms',
            '0',
            '--claude-jitter-ms',
            '0',
            '--retry-cooldown-ms',
            '0',
            '--out',
            outPath,
          ],
          {
            cwd: PACKAGE_ROOT,
            env: {
              ...process.env,
              XIUAI_VERIFY_API_KEY: 'test-cron-key-1234',
              ATTESTATION_WRITE_TOKEN: 'test-write-token-5678',
            },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
        let stdout = ''
        let stderr = ''
        child.stdout.on('data', (chunk: Buffer | string) => {
          stdout += String(chunk)
        })
        child.stderr.on('data', (chunk: Buffer | string) => {
          stderr += String(chunk)
        })
        child.on('error', rejectCli)
        child.on('close', (code) => {
          resolveCli({ exitCode: code, stdout, stderr })
        })
      })

      expect(cliResult.exitCode).toBe(1)
      expect(upstreamRequests).toHaveLength(1)
      expect(publishPutCount).toBe(0)
      expect(cliResult.stderr).toContain('Publish blocked by quality guard')
      expect(cliResult.stderr).toContain('claude-opus-5-5')
      expect(cliResult.stderr).toContain('claude-sonnet-5-5')
      expect(cliResult.stderr).toContain('claude-opus-4-6')

      const written = JSON.parse(await readFile(outPath, 'utf8')) as {
        readonly status: string
        readonly records: readonly { readonly model: string; readonly overallStatus: string }[]
      }
      expect(isValidAttestationSnapshot(written)).toBe(true)
      expect(written.records).toHaveLength(3)
      expect(written.records.every((r) => r.overallStatus === 'aborted')).toBe(true)
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      await new Promise<void>((resolveClose) => {
        mockServer.close(() => resolveClose())
        mockServer.closeAllConnections?.()
      })
    }
  })

  it('classifies transient retryable track failures strictly while rejecting aborted, fingerprint, mismatch, cross-family, and 4xx failures', async () => {
    expect(DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS).toBe(45_000)

    const baseFail = await makeTrack('gemini-4-neon', 'gemini', 'standard-api', 'fail')
    const makeL1Fail = (
      summary: string,
      metrics?: Record<string, string | number | boolean | null>,
    ) => ({
      ...baseFail,
      l1Checks: [
        {
          id: 'l1-runtime-error',
          layer: 'layer1' as const,
          title: 'Protocol request failed',
          status: 'fail' as const,
          summary,
          ...(metrics ? { metrics } : {}),
        },
      ],
    })

    for (const transientSummary of [
      'HTTP 502: Bad Gateway',
      'HTTP 503: Service Unavailable',
      'HTTP 504: Gateway Timeout',
      'Claude Code CLI timed out after 180000ms',
      'The operation was aborted due to timeout',
      'TypeError: fetch failed',
      'read ECONNRESET',
      'socket hang up',
      'Local proxy guard stopped retry loop after 2 consecutive 0-token empty responses for claude-fable-5-1.',
      'Execution error (HTTP 502: bad gateway)',
      'Execution error (HTTP 408: request timeout)',
      'Execution error (HTTP 429: temporary capacity limit)',
    ]) {
      expect(isTransientRetryableTrackFailure(makeL1Fail(transientSummary))).toBe(true)
    }

    const l4ExecErrorTrack = {
      ...baseFail,
      l1ProtocolStatus: 'pass' as const,
      l1Checks: [
        {
          id: 'l1-claude-code-availability',
          layer: 'layer1' as const,
          title: 'Availability',
          status: 'pass' as const,
          summary: 'ok',
        },
      ],
      l4SanityStatus: 'fail' as const,
      l4Tasks: [
        {
          id: 'l4-state',
          kind: 'state_machine' as const,
          title: 'State machine',
          status: 'fail' as const,
          latencyMs: 500,
          reasoningObserved: false,
          summary: 'Execution error (HTTP 502: bad gateway)',
        },
      ],
    }
    expect(isTransientRetryableTrackFailure(l4ExecErrorTrack)).toBe(true)

    const passTrack = await makeTrack('gemini-4-neon', 'gemini', 'standard-api', 'pass')
    const warnTrack = await makeTrack('gemini-4-neon', 'gemini', 'standard-api', 'warn')
    const abortedTrack = await makeTrack('gemini-4-neon', 'gemini', 'standard-api', 'aborted')
    expect(isTransientRetryableTrackFailure(passTrack)).toBe(false)
    expect(isTransientRetryableTrackFailure(warnTrack)).toBe(false)
    expect(isTransientRetryableTrackFailure(abortedTrack)).toBe(false)

    expect(
      isTransientRetryableTrackFailure({
        ...makeL1Fail('HTTP 502: Bad Gateway'),
        l3FingerprintStatus: 'fail',
      }),
    ).toBe(false)

    expect(
      isTransientRetryableTrackFailure({
        ...l4ExecErrorTrack,
        l4Tasks: [
          ...l4ExecErrorTrack.l4Tasks,
          {
            id: 'l4-code',
            kind: 'boundary_code' as const,
            title: 'Boundary code',
            status: 'fail' as const,
            latencyMs: 400,
            reasoningObserved: true,
            summary: 'Mismatch: total: expected 12, got 10',
          },
        ],
      }),
    ).toBe(false)

    for (const nonRetryableSummary of [
      'Mismatch: checksum: expected 42, got 41',
      'Model did not return a valid JSON answer matching the requested keys.',
      'HTTP 400: invalid model parameter',
      'HTTP 401: invalid api key',
      'HTTP 402: payment required',
      'HTTP 403: forbidden client',
      'HTTP 404: model not found',
      'HTTP 409: conflict',
      'HTTP 422: unprocessable entity',
      'Execution error (HTTP 402: insufficient balance)',
      'Execution error (HTTP 403: model forbidden)',
      'Execution error (HTTP 422: invalid schema)',
      'Execution error (HTTP 451: unavailable)',
      'Execution error (local proxy guard upstream_circuit_break: ban scope)',
      'CircuitBreakError: X-Xiu-Ban-Scope active',
      'Returned model "gpt-6-sol" conflicts with requested Claude model "claude-opus-5-5".',
    ]) {
      expect(isTransientRetryableTrackFailure(makeL1Fail(nonRetryableSummary))).toBe(false)
    }

    expect(
      isTransientRetryableTrackFailure(
        makeL1Fail('HTTP 502: masked mismatch', { crossFamilyMismatch: true }),
      ),
    ).toBe(false)
  })

  it('performs one tail retry after cooldown for transient 502/0-token tracks without retrying fingerprint, mismatch, or 403 failures', async () => {
    const makeDetailedTrack = async (
      model: string,
      protocol: 'anthropic' | 'gemini',
      clientTrack: 'claude-code' | 'standard-api',
      overallStatus: 'pass' | 'fail',
      opts: {
        readonly l1Summary?: string
        readonly l3Status?: 'pass' | 'fail' | 'skip'
        readonly l4Summary?: string
      } = {},
    ) => {
      const base = await makeTrack(model, protocol, clientTrack, overallStatus)
      return {
        ...base,
        l1ProtocolStatus: opts.l1Summary ? ('fail' as const) : ('pass' as const),
        l1Checks: opts.l1Summary
          ? [
              {
                id: 'l1-runtime-error',
                layer: 'layer1' as const,
                title: 'Protocol request failed',
                status: 'fail' as const,
                summary: opts.l1Summary,
              },
            ]
          : [
              {
                id: 'l1-ok',
                layer: 'layer1' as const,
                title: 'Availability',
                status: 'pass' as const,
                summary: 'ok',
              },
            ],
        l3FingerprintStatus: opts.l3Status ?? 'skip',
        l4SanityStatus: opts.l4Summary ? ('fail' as const) : ('skip' as const),
        l4Tasks: opts.l4Summary
          ? [
              {
                id: 'l4-state',
                kind: 'state_machine' as const,
                title: 'State machine',
                status: 'fail' as const,
                latencyMs: 300,
                reasoningObserved: false,
                summary: opts.l4Summary,
              },
            ]
          : [],
      }
    }

    const geminiItems = [
      { protocol: 'gemini' as const, model: 'gemini-4-neon' },
      { protocol: 'gemini' as const, model: 'gemini-4-carbon' },
      { protocol: 'gemini' as const, model: 'gemini-helium' },
      { protocol: 'gemini' as const, model: 'gemini-3.5-flash-lite' },
    ]
    const geminiAttempts = new Map<string, number>()
    const geminiCooldowns: number[] = []
    const geminiGaps: string[] = []
    const geminiResults = new Map()

    await runProviderLane({
      laneName: 'gemini',
      items: geminiItems,
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'api',
      claudeCliAvailable: false,
      existingRecords: new Map(),
      resultsByKey: geminiResults,
      waitLaneGap: async (lane) => {
        geminiGaps.push(lane)
      },
      waitCooldown: async (ms) => {
        geminiCooldowns.push(ms)
      },
      log: () => {},
      runClaudeCodeTrack: async () => {
        throw new Error('unexpected cc track')
      },
      runStandardApiTrack: async (_lane, item) => {
        const count = (geminiAttempts.get(item.model) ?? 0) + 1
        geminiAttempts.set(item.model, count)
        if (item.model === 'gemini-4-neon') {
          return count === 1
            ? makeDetailedTrack(item.model, 'gemini', 'standard-api', 'fail', {
                l1Summary: 'HTTP 502: Bad Gateway',
              })
            : makeDetailedTrack(item.model, 'gemini', 'standard-api', 'pass')
        }
        if (item.model === 'gemini-4-carbon') {
          return makeDetailedTrack(item.model, 'gemini', 'standard-api', 'fail', {
            l1Summary:
              count === 1 ? 'HTTP 503: upstream busy #1' : 'HTTP 503: persistent outage #2',
          })
        }
        if (item.model === 'gemini-helium') {
          return makeDetailedTrack(item.model, 'gemini', 'standard-api', 'fail', {
            l1Summary: 'HTTP 403: forbidden model access',
          })
        }
        return makeDetailedTrack(item.model, 'gemini', 'standard-api', 'fail', {
          l3Status: 'fail',
        })
      },
    })

    expect(geminiCooldowns).toEqual([DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS])
    expect(geminiAttempts.get('gemini-4-neon')).toBe(2)
    expect(geminiAttempts.get('gemini-4-carbon')).toBe(2)
    expect(geminiAttempts.get('gemini-helium')).toBe(1)
    expect(geminiAttempts.get('gemini-3.5-flash-lite')).toBe(1)
    expect(geminiGaps).toHaveLength(4)
    expect(geminiResults.get('gemini:gemini-4-neon')?.overallStatus).toBe('pass')
    expect(geminiResults.get('gemini:gemini-4-carbon')?.overallStatus).toBe('fail')
    expect(geminiResults.get('gemini:gemini-4-carbon')?.l1Checks[0]?.summary).toContain(
      'persistent outage #2',
    )
    expect(geminiResults.get('gemini:gemini-helium')?.overallStatus).toBe('fail')
    expect(geminiResults.get('gemini:gemini-3.5-flash-lite')?.overallStatus).toBe('fail')

    const claudeItems = [
      { protocol: 'anthropic' as const, model: 'claude-fable-5-1' },
      { protocol: 'anthropic' as const, model: 'claude-fable-5' },
      { protocol: 'anthropic' as const, model: 'claude-opus-4-6' },
    ]
    const claudeCalls: string[] = []
    const claudeResults = new Map()
    const claudeCooldowns: number[] = []
    let fable51CcCount = 0

    await runProviderLane({
      laneName: 'claude',
      items: claudeItems,
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'both',
      claudeCliAvailable: true,
      existingRecords: new Map(),
      resultsByKey: claudeResults,
      transientRetryCooldownMs: 1200,
      waitCooldown: async (ms) => {
        claudeCooldowns.push(ms)
      },
      waitLaneGap: async () => {},
      log: () => {},
      runClaudeCodeTrack: async (_lane, item) => {
        claudeCalls.push(`cc:${item.model}`)
        if (item.model === 'claude-fable-5-1') {
          fable51CcCount += 1
          return fable51CcCount === 1
            ? makeDetailedTrack(item.model, 'anthropic', 'claude-code', 'fail', {
                l1Summary:
                  'Claude Code request failed (HTTP 429: Local proxy guard stopped retry loop after 2 consecutive 0-token empty responses for claude-fable-5-1.)',
              })
            : makeDetailedTrack(item.model, 'anthropic', 'claude-code', 'pass')
        }
        if (item.model === 'claude-opus-4-6') {
          return makeDetailedTrack(item.model, 'anthropic', 'claude-code', 'fail', {
            l4Summary: 'Mismatch: checksum: expected 99, got 98',
          })
        }
        return makeDetailedTrack(item.model, 'anthropic', 'claude-code', 'pass')
      },
      runStandardApiTrack: async (_lane, item) => {
        claudeCalls.push(`api:${item.model}`)
        if (item.model === 'claude-fable-5') {
          return makeDetailedTrack(item.model, 'anthropic', 'standard-api', 'fail', {
            l3Status: 'fail',
          })
        }
        return makeDetailedTrack(item.model, 'anthropic', 'standard-api', 'pass')
      },
    })

    expect(claudeCooldowns).toEqual([1200])
    expect(claudeCalls).toEqual([
      'cc:claude-fable-5-1',
      'api:claude-fable-5-1',
      'cc:claude-fable-5',
      'api:claude-fable-5',
      'cc:claude-opus-4-6',
      'api:claude-opus-4-6',
      'cc:claude-fable-5-1',
    ])
    expect(claudeResults.get('anthropic:claude-fable-5-1')?.overallStatus).toBe('pass')
    expect(
      claudeResults.get('anthropic:claude-fable-5')?.tracks?.['standard-api']?.overallStatus,
    ).toBe('fail')
    expect(
      claudeResults.get('anthropic:claude-opus-4-6')?.tracks?.['claude-code']?.overallStatus,
    ).toBe('fail')
  })

  it('never runs tail retries after round-1 aborted and halts immediately when aborted occurs during tail retry', async () => {
    const makeTransient502 = async (
      model: string,
      protocol: 'anthropic' | 'gemini',
      clientTrack: 'claude-code' | 'standard-api',
    ) => {
      const base = await makeTrack(model, protocol, clientTrack, 'fail')
      return {
        ...base,
        l1ProtocolStatus: 'fail' as const,
        l1Checks: [
          {
            id: 'l1-runtime-error',
            layer: 'layer1' as const,
            title: 'Protocol request failed',
            status: 'fail' as const,
            summary: 'HTTP 502: Bad Gateway',
          },
        ],
      }
    }

    const round1AbortCalls: string[] = []
    let round1AbortCooldownCalls = 0
    await runProviderLane({
      laneName: 'gemini',
      items: [
        { protocol: 'gemini', model: 'gemini-4-neon' },
        { protocol: 'gemini', model: 'gemini-4-carbon' },
      ],
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'api',
      claudeCliAvailable: false,
      existingRecords: new Map(),
      resultsByKey: new Map(),
      transientRetryCooldownMs: 1000,
      waitCooldown: async () => {
        round1AbortCooldownCalls += 1
      },
      waitLaneGap: async () => {},
      log: () => {},
      runClaudeCodeTrack: async () => {
        throw new Error('unexpected cc')
      },
      runStandardApiTrack: async (_lane, item) => {
        round1AbortCalls.push(item.model)
        if (item.model === 'gemini-4-neon') {
          return makeTransient502(item.model, 'gemini', 'standard-api')
        }
        return makeTrack(item.model, 'gemini', 'standard-api', 'aborted')
      },
    })
    expect(round1AbortCalls).toEqual(['gemini-4-neon', 'gemini-4-carbon'])
    expect(round1AbortCooldownCalls).toBe(0)

    const tailAbortCalls: string[] = []
    const tailAbortResults = new Map()
    let neonRetryCount = 0
    await runProviderLane({
      laneName: 'claude',
      items: [
        { protocol: 'anthropic', model: 'claude-sonnet-5-5' },
        { protocol: 'anthropic', model: 'claude-fable-5-1' },
      ],
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'api',
      claudeCliAvailable: false,
      existingRecords: new Map(),
      resultsByKey: tailAbortResults,
      transientRetryCooldownMs: 0,
      waitLaneGap: async () => {},
      log: () => {},
      runClaudeCodeTrack: async () => {
        throw new Error('unexpected cc')
      },
      runStandardApiTrack: async (_lane, item) => {
        tailAbortCalls.push(item.model)
        if (item.model === 'claude-sonnet-5-5') {
          neonRetryCount += 1
          return neonRetryCount === 1
            ? makeTransient502(item.model, 'anthropic', 'standard-api')
            : makeTrack(item.model, 'anthropic', 'standard-api', 'aborted')
        }
        return makeTransient502(item.model, 'anthropic', 'standard-api')
      },
    })

    expect(tailAbortCalls).toEqual(['claude-sonnet-5-5', 'claude-fable-5-1', 'claude-sonnet-5-5'])
    const orderedTailAbort = [
      tailAbortResults.get('anthropic:claude-sonnet-5-5'),
      tailAbortResults.get('anthropic:claude-fable-5-1'),
    ].filter((r): r is NonNullable<typeof r> => Boolean(r))
    expect(collectAbortedAttestationModels(orderedTailAbort).map((a) => a.model)).toEqual([
      'claude-sonnet-5-5',
    ])
  })

  it('records l1-circuit-break with kind and redacted message when circuitBreak fires with null layer1', async () => {
    const syntheticSecret = ['sk', 'ant', 'fixture', '9999888877776666'].join('-')
    const baseline = createPendingAttestationSnapshot(manifest).dubiasBaseline

    const record = await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: '2026-12-20T03:00:00.000Z',
      durationMs: 180,
      clientTrack: 'standard-api',
      clientIdentity: null,
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
        transportMode: 'direct',
      },
      overallStatus: 'aborted',
      circuitBreak: {
        kind: 'non_cc_toggle_required',
        httpStatus: 400,
        message: `HTTP 400: This group only allows Claude Code clients (ref ${syntheticSecret})`,
      },
      layer1: null,
      layer2: null,
      layer3: null,
      layer4: null,
      baseline,
    })

    expect(record.overallStatus).toBe('aborted')
    expect(record.l1ProtocolStatus).toBe('aborted')
    expect(record.l1Checks).toHaveLength(1)
    expect(record.l1Checks[0]).toMatchObject({
      id: 'l1-circuit-break',
      layer: 'layer1',
      dimension: 'authenticity',
      title: 'Gateway policy or client-restriction circuit break',
      status: 'aborted',
      metrics: {
        kind: 'non_cc_toggle_required',
        httpStatus: 400,
      },
    })
    expect(record.l1Checks[0]?.summary).toContain('[REDACTED]')
    expect(record.l1Checks[0]?.summary).not.toContain(syntheticSecret)

    const existingAbortedRecord = await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: '2026-12-20T03:01:00.000Z',
      durationMs: 50,
      clientTrack: 'standard-api',
      clientIdentity: null,
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        protocol: 'anthropic',
        model: 'claude-opus-5-5',
        transportMode: 'direct',
      },
      overallStatus: 'aborted',
      circuitBreak: {
        kind: 'ban_scope_block',
        httpStatus: 429,
        message: 'Gateway policy circuit breaker triggered (HTTP 429).',
      },
      layer1: {
        status: 'aborted',
        protocol: 'anthropic',
        returnedModel: null,
        requestId: null,
        checks: [
          {
            id: 'l1-lane-circuit-break',
            layer: 'layer1',
            title: 'Halted after Claude lane circuit break',
            status: 'aborted',
            summary: 'Already halted',
          },
        ],
        jitter: null,
        differentialDelta: null,
      },
      layer2: null,
      layer3: null,
      layer4: null,
      baseline,
    })
    expect(existingAbortedRecord.l1Checks).toHaveLength(1)
    expect(existingAbortedRecord.l1Checks[0]?.id).toBe('l1-lane-circuit-break')

    expect(isClientRestrictionCircuitBreak({ kind: 'non_cc_toggle_required' })).toBe(true)
    expect(isClientRestrictionCircuitBreak({ kind: 'ban_scope_block' })).toBe(false)
    expect(isClientRestrictionCircuitBreak({ kind: 'template_block' })).toBe(false)
    expect(isClientRestrictionCircuitBreak(null)).toBe(false)
    expect(isClientRestrictionCircuitBreak(undefined)).toBe(false)

    const skippedRecord = await makeClientRestrictedSkippedTrackRecord(
      manifest,
      'https://router-api.xiu.ai',
      { protocol: 'anthropic', model: 'claude-opus-5-5' },
      'standard-api',
      142,
      `HTTP 400: client restricted (${syntheticSecret})`,
    )
    expect(skippedRecord.overallStatus).toBe('skip')
    expect(skippedRecord.l1ProtocolStatus).toBe('skip')
    expect(skippedRecord.l2TokenizerStatus).toBe('skip')
    expect(skippedRecord.l3FingerprintStatus).toBe('skip')
    expect(skippedRecord.l4SanityStatus).toBe('skip')
    expect(skippedRecord.l1Checks).toHaveLength(1)
    expect(skippedRecord.l1Checks[0]).toMatchObject({
      id: 'l1-client-type-restricted',
      layer: 'layer1',
      dimension: 'protocol_native',
      title: 'Client-type access boundary',
      status: 'skip',
      summary:
        'This model or group restricts standard API access to specific client types (such as Claude Code CLI); Standard API track skipped without affecting other models.',
    })
    expect(JSON.stringify(skippedRecord)).not.toContain(syntheticSecret)

    const roundtripSnapshot = await sealAttestationSnapshot(manifest, [
      record,
      existingAbortedRecord,
      skippedRecord,
    ])

    const circuitBreakRoundtrip = attestationRecordToVerifyReport(record, roundtripSnapshot)
    expect(circuitBreakRoundtrip.protocolObservation).toMatchObject({
      nativePassThrough: 'unavailable',
      thinkingSignatureObserved: null,
      promptCacheReadObserved: null,
      trueStreamingObserved: null,
    })
    expect(circuitBreakRoundtrip.protocolObservation?.summary).toContain('circuit break')
    expect(circuitBreakRoundtrip.protocolObservation?.summary).not.toContain('succeeded')

    const laneAbortedRoundtrip = attestationRecordToVerifyReport(
      existingAbortedRecord,
      roundtripSnapshot,
    )
    expect(laneAbortedRoundtrip.protocolObservation).toMatchObject({
      nativePassThrough: 'unavailable',
      thinkingSignatureObserved: null,
      promptCacheReadObserved: null,
      trueStreamingObserved: null,
    })

    const skippedRoundtrip = attestationRecordToVerifyReport(skippedRecord, roundtripSnapshot)
    expect(skippedRoundtrip.protocolObservation).toMatchObject({
      nativePassThrough: 'unavailable',
      thinkingSignatureObserved: null,
      promptCacheReadObserved: null,
      trueStreamingObserved: null,
    })
    expect(skippedRoundtrip.protocolObservation?.summary).toContain('specific client types')
    expect(skippedRoundtrip.protocolObservation?.summary).not.toContain('succeeded')

    const geminiAborted = await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: '2026-12-20T03:02:00.000Z',
      durationMs: 60,
      clientTrack: 'standard-api',
      clientIdentity: null,
      target: {
        baseUrl: 'https://router-api.xiu.ai',
        protocol: 'gemini',
        model: 'gemini-4-neon',
        transportMode: 'direct',
      },
      overallStatus: 'fail',
      circuitBreak: null,
      layer1: {
        status: 'fail',
        protocol: 'gemini',
        returnedModel: null,
        requestId: null,
        checks: [
          {
            id: 'l1-runtime-error',
            layer: 'layer1',
            title: 'Protocol request failed',
            status: 'fail',
            summary: 'HTTP 502: Bad Gateway',
          },
        ],
        jitter: null,
        differentialDelta: null,
      },
      layer2: null,
      layer3: null,
      layer4: null,
      baseline,
    })
    const geminiRuntimeFailRoundtrip = attestationRecordToVerifyReport(
      geminiAborted,
      await sealAttestationSnapshot(manifest, [geminiAborted]),
    )
    expect(geminiRuntimeFailRoundtrip.protocolObservation).toMatchObject({
      nativePassThrough: 'unavailable',
      thinkingSignatureObserved: null,
      promptCacheReadObserved: null,
      trueStreamingObserved: null,
    })
  })

  it('skips standard-api without halting Claude lane, tail retry, or KV publish when dual-track model returns non_cc_toggle_required', async () => {
    const items = [
      { protocol: 'anthropic' as const, model: 'claude-sonnet-5-5' },
      { protocol: 'anthropic' as const, model: 'claude-opus-5-5' },
      { protocol: 'anthropic' as const, model: 'claude-haiku-5-5' },
    ]
    const executedCalls: string[] = []
    const cooldowns: number[] = []
    const resultsByKey = new Map()
    let sonnetCcAttempts = 0
    let opusApiTransportCalls = 0

    const restrictedTransport: VerifyTransport = async () => {
      opusApiTransportCalls += 1
      return new Response(
        JSON.stringify({
          error: { message: 'This group only allows Claude Code clients' },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      )
    }

    await runProviderLane({
      laneName: 'claude',
      items,
      manifest,
      baseUrl: 'https://router-api.xiu.ai',
      claudeTracksMode: 'both',
      claudeCliAvailable: true,
      existingRecords: new Map(),
      resultsByKey,
      transientRetryCooldownMs: 500,
      waitCooldown: async (ms) => {
        cooldowns.push(ms)
      },
      waitLaneGap: async () => {},
      log: () => {},
      runClaudeCodeTrack: async (_lane, item) => {
        executedCalls.push(`cc:${item.model}`)
        if (item.model === 'claude-sonnet-5-5') {
          sonnetCcAttempts += 1
          if (sonnetCcAttempts === 1) {
            const transientFail = await makeTrack(item.model, 'anthropic', 'claude-code', 'fail')
            return {
              ...transientFail,
              l1ProtocolStatus: 'fail',
              l1Checks: [
                {
                  id: 'l1-runtime-error',
                  layer: 'layer1',
                  title: 'Protocol request failed',
                  status: 'fail',
                  summary:
                    'Local proxy guard stopped retry loop after 2 consecutive 0-token empty responses for claude-sonnet-5-5.',
                },
              ],
            }
          }
        }
        return makeTrack(item.model, 'anthropic', 'claude-code', 'pass')
      },
      runStandardApiTrack: async (_lane, item) => {
        executedCalls.push(`api:${item.model}`)
        if (item.model === 'claude-opus-5-5') {
          const report = await runVerificationSuite({
            target: {
              baseUrl: 'https://router-api.xiu.ai',
              apiKey: 'test-key-cc-only-1234',
              protocol: 'anthropic',
              model: item.model,
              transportMode: 'direct',
            },
            layers: { layer1: true, layer2: false, layer3: false, layer4: false },
            manifest,
            transport: restrictedTransport,
          })
          expect(isClientRestrictionCircuitBreak(report.circuitBreak)).toBe(true)
          return makeClientRestrictedSkippedTrackRecord(
            manifest,
            'https://router-api.xiu.ai',
            item,
            'standard-api',
            report.durationMs,
            report.circuitBreak?.message ?? '',
          )
        }
        return makeTrack(item.model, 'anthropic', 'standard-api', 'pass')
      },
    })

    expect(opusApiTransportCalls).toBe(1)
    expect(cooldowns).toEqual([500])
    expect(executedCalls).toEqual([
      'cc:claude-sonnet-5-5',
      'api:claude-sonnet-5-5',
      'cc:claude-opus-5-5',
      'api:claude-opus-5-5',
      'cc:claude-haiku-5-5',
      'api:claude-haiku-5-5',
      'cc:claude-sonnet-5-5',
    ])

    const ordered = items
      .map((item) => resultsByKey.get(`${item.protocol}:${item.model}`))
      .filter((r): r is NonNullable<typeof r> => Boolean(r))
    expect(ordered).toHaveLength(3)

    const sonnetRecord = ordered[0]
    const opusRecord = ordered[1]
    const haikuRecord = ordered[2]
    expect(sonnetRecord?.overallStatus).toBe('pass')
    expect(opusRecord?.overallStatus).toBe('pass')
    expect(opusRecord?.tracks?.['claude-code']?.overallStatus).toBe('pass')
    expect(opusRecord?.tracks?.['standard-api']?.overallStatus).toBe('skip')
    expect(opusRecord?.tracks?.['standard-api']?.l1Checks[0]?.id).toBe('l1-client-type-restricted')
    expect(haikuRecord?.overallStatus).toBe('pass')
    expect(haikuRecord?.tracks?.['claude-code']?.overallStatus).toBe('pass')
    expect(haikuRecord?.tracks?.['standard-api']?.overallStatus).toBe('pass')

    const failedCc = await makeTrack('claude-opus-5-5', 'anthropic', 'claude-code', 'fail')
    const warnCc = await makeTrack('claude-opus-5-5', 'anthropic', 'claude-code', 'warn')
    const skippedApi = opusRecord?.tracks?.['standard-api'] ?? null
    expect(mergeDualTrackAttestationRecord(failedCc, skippedApi)?.overallStatus).toBe('fail')
    expect(mergeDualTrackAttestationRecord(warnCc, skippedApi)?.overallStatus).toBe('warn')

    const sealed = await sealAttestationSnapshot(manifest, ordered)
    const methods: string[] = []
    let storedSealed: string | null = null
    const publishOutcome = await publishWithQualityGuard({
      orderedRecords: ordered,
      snapshot: sealed,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken: 'write-token-secret',
      fetchImpl: async (_url, init) => {
        methods.push(init?.method ?? 'GET')
        if (init?.method === 'PUT') {
          storedSealed = String(init.body ?? '')
          return new Response('ok', { status: 200 })
        }
        if (!storedSealed) {
          return new Response(JSON.stringify({ error: { message: 'Not found' } }), {
            status: 404,
            headers: { 'content-type': 'application/json' },
          })
        }
        return new Response(storedSealed, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      },
      stdout: () => {},
      stderr: () => {},
    })
    expect(publishOutcome.published).toBe(true)
    expect(publishOutcome.exitCode).toBe(0)
    expect(publishOutcome.guard.abortedCount).toBe(0)
    expect(methods).toEqual(['GET', 'PUT', 'GET'])

    const standardApiRequests: string[] = []
    let publishedBody = ''
    let publishPutCount = 0
    const dualMockServer = createServer((req, res) => {
      const reqUrl = req.url ?? '/'
      let bodyText = ''
      req.on('data', (chunk: Buffer | string) => {
        bodyText += String(chunk)
      })
      req.on('end', () => {
        const reqPath = new URL(reqUrl, 'http://127.0.0.1').pathname
        if (reqPath === '/attestation.json' && req.method === 'PUT') {
          publishPutCount += 1
          publishedBody = bodyText
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: true }))
          return
        }
        if (reqPath === '/attestation.json' && req.method === 'GET') {
          if (!publishedBody) {
            res.writeHead(404, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: { message: 'Not found' } }))
            return
          }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(publishedBody)
          return
        }
        const parsed = bodyText ? (JSON.parse(bodyText) as { model?: string }) : {}
        const model = parsed.model ?? 'claude-haiku-5-5'
        const ua = String(req.headers['user-agent'] ?? '')
        if (ua.includes('claude-cli/')) {
          res.writeHead(200, {
            'content-type': 'text/event-stream',
            'request-id': `req_cc_${model}`,
          })
          const sig = 'Eq0BCgIYAhIMccDualTrackSignaturePayload0123456789abcdef0123456789'
          res.end(
            `${[
              `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_cc', model, usage: { input_tokens: 24, output_tokens: 0 } } })}`,
              `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: 'ok' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: sig } })}`,
              `data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`,
              `data: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'text', text: '' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: 'OK' } })}`,
              `data: ${JSON.stringify({ type: 'content_block_stop', index: 1 })}`,
              `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 12 } })}`,
              `data: ${JSON.stringify({ type: 'message_stop' })}`,
            ].join('\n\n')}\n\n`,
          )
          return
        }
        standardApiRequests.push(model)
        if (model === 'claude-haiku-5-5') {
          res.writeHead(400, { 'content-type': 'application/json' })
          res.end(
            JSON.stringify({ error: { message: 'This group only allows Claude Code clients' } }),
          )
          return
        }
        const sampleNumbers = Array.from({ length: 360 }, (_, idx) => (idx * 37 + 13) % 100).join(
          ' ',
        )
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'request-id': `req_api_${model}`,
        })
        res.end(
          `${[
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_api', model, usage: { input_tokens: 20, output_tokens: 0 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: sampleNumbers } })}`,
            `data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`,
            `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 180 } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ].join('\n\n')}\n\n`,
        )
      })
    })

    await new Promise<void>((resolveReady, rejectReady) => {
      dualMockServer.once('error', rejectReady)
      dualMockServer.listen(0, '127.0.0.1', () => {
        dualMockServer.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'xiuai-cron-dual-cc-only-'))
    const outPath = join(tempDir, 'attestation-dual.json')
    const stubCliPath = join(tempDir, 'stub-claude.mjs')
    await writeFile(
      stubCliPath,
      [
        `#!${process.execPath}`,
        'const args = process.argv.slice(2);',
        'if (args.includes("--version")) { console.log("2.1.353 (Claude Code)"); process.exit(0); }',
        'const modelIdx = args.indexOf("--model");',
        'const model = modelIdx >= 0 ? args[modelIdx + 1] : "claude-haiku-5-5";',
        'const base = process.env.ANTHROPIC_BASE_URL;',
        'const tok = process.env.ANTHROPIC_AUTH_TOKEN;',
        'const r = await fetch(base + "/v1/messages", {',
        '  method: "POST",',
        '  headers: { "content-type": "application/json", "user-agent": "claude-cli/2.1.353 (external, cli)", "authorization": "Bearer " + tok },',
        '  body: JSON.stringify({ model, stream: true, max_tokens: 2048, thinking: { type: "adaptive" }, messages: [{ role: "user", content: "ping" }] }),',
        '});',
        'const txt = await r.text();',
        'if (!r.ok) { process.stderr.write(txt); process.exit(1); }',
        'process.stdout.write("OK");',
      ].join('\n'),
      'utf8',
    )
    await chmod(stubCliPath, 0o755)

    const { port } = dualMockServer.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`

    try {
      const cliResult = await new Promise<{
        readonly exitCode: number | null
        readonly stdout: string
        readonly stderr: string
      }>((resolveCli, rejectCli) => {
        const child = spawn(
          process.execPath,
          [
            join(PACKAGE_ROOT, 'scripts', 'attestation-cron.mjs'),
            '--base-url',
            origin,
            '--publish-url',
            `${origin}/attestation.json`,
            '--claude-tracks',
            'both',
            '--claude-cli-path',
            stubCliPath,
            '--targets',
            'anthropic:claude-haiku-5-5,anthropic:claude-haiku-4-5',
            '--allow-partial-overwrite',
            '--claude-delay-ms',
            '0',
            '--claude-jitter-ms',
            '0',
            '--retry-cooldown-ms',
            '0',
            '--out',
            outPath,
          ],
          {
            cwd: PACKAGE_ROOT,
            env: {
              ...process.env,
              XIUAI_VERIFY_API_KEY: 'test-cron-dual-key-1234',
              ATTESTATION_WRITE_TOKEN: 'test-write-token-5678',
            },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
        let stdout = ''
        let stderr = ''
        child.stdout.on('data', (chunk: Buffer | string) => {
          stdout += String(chunk)
        })
        child.stderr.on('data', (chunk: Buffer | string) => {
          stderr += String(chunk)
        })
        child.on('error', rejectCli)
        child.on('close', (code) => {
          resolveCli({ exitCode: code, stdout, stderr })
        })
      })

      expect(cliResult.exitCode).toBe(0)
      expect(publishPutCount).toBe(1)
      expect(standardApiRequests.filter((m) => m === 'claude-haiku-5-5')).toHaveLength(1)
      expect(standardApiRequests.some((m) => m === 'claude-haiku-4-5')).toBe(true)
      expect(cliResult.stderr).toContain(
        '[claude api info] claude-haiku-5-5 restricts standard-api to Claude Code clients; marking standard-api track as skip and continuing.',
      )

      const written = JSON.parse(await readFile(outPath, 'utf8')) as {
        readonly records: readonly {
          readonly model: string
          readonly overallStatus: string
          readonly tracks?: {
            readonly 'claude-code'?: { readonly overallStatus: string }
            readonly 'standard-api'?: {
              readonly overallStatus: string
              readonly l1Checks: readonly { readonly id: string; readonly status: string }[]
            }
          }
        }[]
      }
      expect(isValidAttestationSnapshot(written)).toBe(true)
      expect(written.records).toHaveLength(2)
      expect(written.records[0]?.model).toBe('claude-haiku-5-5')
      expect(written.records[0]?.overallStatus).toBe('pass')
      expect(written.records[0]?.tracks?.['claude-code']?.overallStatus).toBe('pass')
      expect(written.records[0]?.tracks?.['standard-api']?.overallStatus).toBe('skip')
      expect(written.records[0]?.tracks?.['standard-api']?.l1Checks[0]?.id).toBe(
        'l1-client-type-restricted',
      )
      expect(written.records[1]?.model).toBe('claude-haiku-4-5')
      expect(written.records[1]?.overallStatus).not.toBe('aborted')
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      await new Promise<void>((resolveClose) => {
        dualMockServer.close(() => resolveClose())
        dualMockServer.closeAllConnections?.()
      })
    }
  })

  it('still halts Claude lane immediately, cancels tail retries, and blocks KV publish on ban_scope_block or template_block', async () => {
    const scenarios = [
      {
        name: 'ban_scope_block' as const,
        expectedHttpStatus: 429,
        transport: async () =>
          new Response(
            JSON.stringify({ error: { message: 'Temporary Claude family ban active' } }),
            {
              status: 429,
              headers: {
                'content-type': 'application/json',
                'x-xiu-ban-scope': 'claude_family',
              },
            },
          ),
      },
      {
        name: 'template_block' as const,
        expectedHttpStatus: 400,
        transport: async () =>
          new Response(
            JSON.stringify({ error: { message: 'anti-distillation template block triggered' } }),
            {
              status: 400,
              headers: { 'content-type': 'application/json' },
            },
          ),
      },
    ]

    for (const scenario of scenarios) {
      const items = [
        { protocol: 'anthropic' as const, model: 'claude-sonnet-5-5' },
        { protocol: 'anthropic' as const, model: 'claude-opus-5-5' },
        { protocol: 'anthropic' as const, model: 'claude-haiku-5-5' },
      ]
      const executedCalls: string[] = []
      const resultsByKey = new Map()
      let cooldownCalls = 0
      let breakerTransportCalls = 0

      await runProviderLane({
        laneName: 'claude',
        items,
        manifest,
        baseUrl: 'https://router-api.xiu.ai',
        claudeTracksMode: 'both',
        claudeCliAvailable: true,
        existingRecords: new Map(),
        resultsByKey,
        transientRetryCooldownMs: 500,
        waitCooldown: async () => {
          cooldownCalls += 1
        },
        waitLaneGap: async () => {},
        log: () => {},
        runClaudeCodeTrack: async (_lane, item) => {
          executedCalls.push(`cc:${item.model}`)
          if (item.model === 'claude-sonnet-5-5') {
            const transientFail = await makeTrack(item.model, 'anthropic', 'claude-code', 'fail')
            return {
              ...transientFail,
              l1ProtocolStatus: 'fail',
              l1Checks: [
                {
                  id: 'l1-runtime-error',
                  layer: 'layer1',
                  title: 'Protocol request failed',
                  status: 'fail',
                  summary:
                    'Local proxy guard stopped retry loop after 2 consecutive 0-token empty responses for claude-sonnet-5-5.',
                },
              ],
            }
          }
          return makeTrack(item.model, 'anthropic', 'claude-code', 'pass')
        },
        runStandardApiTrack: async (_lane, item) => {
          executedCalls.push(`api:${item.model}`)
          if (item.model === 'claude-opus-5-5') {
            const report = await runVerificationSuite({
              target: {
                baseUrl: 'https://router-api.xiu.ai',
                apiKey: 'test-key-breaker-1234',
                protocol: 'anthropic',
                model: item.model,
                transportMode: 'direct',
              },
              layers: { layer1: true, layer2: false, layer3: false, layer4: false },
              manifest,
              transport: async () => {
                breakerTransportCalls += 1
                return scenario.transport()
              },
            })
            expect(report.circuitBreak?.kind).toBe(scenario.name)
            expect(isClientRestrictionCircuitBreak(report.circuitBreak)).toBe(false)
            return stripRecordTracks(await reportToAttestationRecord(report))
          }
          return makeTrack(item.model, 'anthropic', 'standard-api', 'pass')
        },
      })

      expect(breakerTransportCalls).toBe(1)
      expect(cooldownCalls).toBe(0)
      expect(executedCalls).toEqual([
        'cc:claude-sonnet-5-5',
        'api:claude-sonnet-5-5',
        'cc:claude-opus-5-5',
        'api:claude-opus-5-5',
      ])

      const ordered = items
        .map((item) => resultsByKey.get(`${item.protocol}:${item.model}`))
        .filter((r): r is NonNullable<typeof r> => Boolean(r))
      expect(ordered).toHaveLength(3)
      expect(ordered[1]?.tracks?.['standard-api']?.overallStatus).toBe('aborted')
      expect(ordered[1]?.tracks?.['standard-api']?.l1Checks[0]).toMatchObject({
        id: 'l1-circuit-break',
        status: 'aborted',
        metrics: {
          kind: scenario.name,
          httpStatus: scenario.expectedHttpStatus,
        },
      })
      expect(ordered[2]?.overallStatus).toBe('aborted')
      expect(ordered[2]?.tracks?.['claude-code']?.overallStatus).toBe('aborted')
      expect(ordered[2]?.tracks?.['standard-api']?.overallStatus).toBe('aborted')

      const sealed = await sealAttestationSnapshot(manifest, ordered)
      let putAttempts = 0
      const publishOutcome = await publishWithQualityGuard({
        orderedRecords: ordered,
        snapshot: sealed,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'write-token-secret',
        fetchImpl: async () => {
          putAttempts += 1
          return new Response('ok', { status: 200 })
        },
        stderr: () => {},
      })
      expect(publishOutcome.published).toBe(false)
      expect(publishOutcome.exitCode).toBe(1)
      expect(publishOutcome.guard.abortedCount).toBe(2)
      expect(putAttempts).toBe(0)
    }
  })

  it('keeps strict aborted stop-loss in api-only claudeTracksMode when non_cc_toggle_required occurs', async () => {
    const upstreamRequests: string[] = []
    let publishPutCount = 0

    const mockServer = createServer((req, res) => {
      const reqUrl = req.url ?? '/'
      const reqPath = new URL(reqUrl, 'http://127.0.0.1').pathname
      if (reqPath === '/attestation.json' && req.method === 'PUT') {
        publishPutCount += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      upstreamRequests.push(`${req.method ?? 'GET'} ${reqUrl}`)
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'This group only allows Claude Code clients' } }))
    })

    await new Promise<void>((resolveReady, rejectReady) => {
      mockServer.once('error', rejectReady)
      mockServer.listen(0, '127.0.0.1', () => {
        mockServer.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'xiuai-cron-api-only-cc-group-'))
    const outPath = join(tempDir, 'attestation-api-only.json')
    const { port } = mockServer.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`

    try {
      const cliResult = await new Promise<{
        readonly exitCode: number | null
        readonly stdout: string
        readonly stderr: string
      }>((resolveCli, rejectCli) => {
        const child = spawn(
          process.execPath,
          [
            join(PACKAGE_ROOT, 'scripts', 'attestation-cron.mjs'),
            '--base-url',
            origin,
            '--publish-url',
            `${origin}/attestation.json`,
            '--claude-tracks',
            'api',
            '--targets',
            'anthropic:claude-opus-5-5,anthropic:claude-haiku-5-5',
            '--allow-partial-overwrite',
            '--claude-delay-ms',
            '0',
            '--claude-jitter-ms',
            '0',
            '--retry-cooldown-ms',
            '0',
            '--out',
            outPath,
          ],
          {
            cwd: PACKAGE_ROOT,
            env: {
              ...process.env,
              XIUAI_VERIFY_API_KEY: 'test-cron-api-only-key-1234',
              ATTESTATION_WRITE_TOKEN: 'test-write-token-5678',
            },
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
        let stdout = ''
        let stderr = ''
        child.stdout.on('data', (chunk: Buffer | string) => {
          stdout += String(chunk)
        })
        child.stderr.on('data', (chunk: Buffer | string) => {
          stderr += String(chunk)
        })
        child.on('error', rejectCli)
        child.on('close', (code) => {
          resolveCli({ exitCode: code, stdout, stderr })
        })
      })

      expect(cliResult.exitCode).toBe(1)
      expect(upstreamRequests).toHaveLength(1)
      expect(publishPutCount).toBe(0)
      expect(cliResult.stderr).toContain('Publish blocked by quality guard')
      expect(cliResult.stderr).not.toContain('marking standard-api track as skip')

      const written = JSON.parse(await readFile(outPath, 'utf8')) as {
        readonly records: readonly {
          readonly model: string
          readonly overallStatus: string
          readonly l1Checks: readonly {
            readonly id: string
            readonly status: string
            readonly metrics?: Readonly<Record<string, string | number | boolean | null>>
          }[]
        }[]
      }
      expect(isValidAttestationSnapshot(written)).toBe(true)
      expect(written.records).toHaveLength(2)
      expect(written.records[0]?.overallStatus).toBe('aborted')
      expect(written.records[0]?.l1Checks[0]).toMatchObject({
        id: 'l1-circuit-break',
        status: 'aborted',
        metrics: {
          kind: 'non_cc_toggle_required',
          httpStatus: 400,
        },
      })
      expect(written.records[1]?.overallStatus).toBe('aborted')
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      await new Promise<void>((resolveClose) => {
        mockServer.close(() => resolveClose())
        mockServer.closeAllConnections?.()
      })
    }
  })
})

describe('CLI metadata flags & dist declaration postprocessing', () => {
  const stripFlags = process.allowedNodeEnvironmentFlags.has('--experimental-strip-types')
    ? ['--no-experimental-strip-types']
    : []

  const runNodeScript = (args: readonly string[]) =>
    new Promise<{
      readonly exitCode: number | null
      readonly stdout: string
      readonly stderr: string
    }>((resolveRun, rejectRun) => {
      const child = spawn(process.execPath, [...stripFlags, ...args], {
        cwd: PACKAGE_ROOT,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (chunk: Buffer | string) => {
        stdout += String(chunk)
      })
      child.stderr.on('data', (chunk: Buffer | string) => {
        stderr += String(chunk)
      })
      child.on('error', rejectRun)
      child.on('close', (code) => {
        resolveRun({ exitCode: code, stdout, stderr })
      })
    })

  it('prints package version and usage help with exit code 0 without TS stripping', async () => {
    const cliPath = join(PACKAGE_ROOT, 'bin/cli.mjs')
    const pkg = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'package.json'), 'utf8')) as {
      readonly name: string
      readonly version: string
      readonly homepage: string
    }

    const versionRes = await runNodeScript([cliPath, '--version'])
    expect(versionRes.exitCode).toBe(0)
    expect(versionRes.stderr).toBe('')
    expect(versionRes.stdout.trim()).toBe(`${pkg.name} ${pkg.version}`)

    const shortVersionRes = await runNodeScript([cliPath, '-v'])
    expect(shortVersionRes.exitCode).toBe(0)
    expect(shortVersionRes.stdout.trim()).toBe(`${pkg.name} ${pkg.version}`)

    const helpRes = await runNodeScript([cliPath, '--help'])
    expect(helpRes.exitCode).toBe(0)
    expect(helpRes.stderr).toBe('')
    expect(helpRes.stdout).toContain(`${pkg.name} v${pkg.version}`)
    expect(helpRes.stdout).toContain('https://github.com/xiuai-labs/api-verify')
    expect(helpRes.stdout).toContain(pkg.homepage)
    expect(helpRes.stdout).toContain('--version')
    expect(helpRes.stdout).toContain('--help')
  })

  it('rewrites relative .ts specifiers in generated .d.ts files to .js and cleans target dir', async () => {
    const tempDir = await mkdtemp(join(tmpdir(), 'api-verify-finalize-dts-'))
    const scriptPath = join(PACKAGE_ROOT, 'scripts/finalize-dist.mjs')
    try {
      const sampleFile = join(tempDir, 'index.d.ts')
      await writeFile(
        sampleFile,
        [
          "export * from './attestation.ts';",
          "import type { Foo } from '../types.ts';",
          "export type Lazy = import('./runner.ts').Runner;",
          "import type { AlreadyDts } from './keep.d.ts';",
          "import type { External } from 'external-pkg/mod.ts';",
          '',
        ].join('\n'),
        'utf8',
      )

      const rewriteRes = await runNodeScript([scriptPath, 'rewrite-dts', tempDir])
      expect(rewriteRes.exitCode).toBe(0)
      expect(rewriteRes.stderr).toBe('')

      const rewritten = await readFile(sampleFile, 'utf8')
      expect(rewritten).toBe(
        [
          "export * from './attestation.js';",
          "import type { Foo } from '../types.js';",
          "export type Lazy = import('./runner.js').Runner;",
          "import type { AlreadyDts } from './keep.d.ts';",
          "import type { External } from 'external-pkg/mod.ts';",
          '',
        ].join('\n'),
      )

      const cleanRes = await runNodeScript([scriptPath, 'clean', tempDir])
      expect(cleanRes.exitCode).toBe(0)
      await expect(readFile(sampleFile, 'utf8')).rejects.toThrow()
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
    }
  })
})
