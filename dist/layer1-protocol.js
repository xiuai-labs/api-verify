import { buildProtocolHeaders, buildSafeAnthropicThinking, DEFAULT_TIMEOUT_MS, GEMINI_GENTLE_THROTTLE_MS, isCrossFamilyModelMismatch, isFlagshipModel, resolveCompletionUrl, sanitizeAnthropicBody, sendWithRetry, sleepWithSignal, supportsAdaptiveClaudeThinking, } from "./protocols.js";
import { CircuitBreakError, describeUpstreamRefusal, readProtocolResponse, } from "./sse.js";
const CACHE_STABLE_TOOL = {
    name: 'inspect_service_manifest',
    description: 'Read-only helper that inspects a normalized deployment manifest entry by service key and environment name.',
    input_schema: {
        type: 'object',
        properties: {
            service_key: { type: 'string', description: 'Logical service identifier.' },
            environment: { type: 'string', enum: ['staging', 'production'] },
        },
        required: ['service_key', 'environment'],
    },
};
function buildStableEngineeringCorpus() {
    const sections = [];
    for (let i = 1; i <= 24; i += 1) {
        const idx = String(i).padStart(2, '0');
        sections.push(`[module-${idx}] service=edge-gateway-${idx} region=us-west-${(i % 3) + 1} retries=${(i % 4) + 1} timeout_ms=${1200 + i * 75} ` +
            `circuit_breaker_threshold=${40 + i} keepalive_pool=${16 + i * 2} health_path=/internal/v2/health/module-${idx} ` +
            `notes="Stateless reverse proxy worker handling deterministic header validation, upstream TLS verification, and structured telemetry export for tier-${(i % 4) + 1} workloads."`);
    }
    return sections.join('\n');
}
const LONG_ENGINEERING_PASSAGE = [
    'Release checklist for cluster shard-14 migration:',
    '1. Drain active HTTP/2 connections on ingress-east-03 before rotating upstream target weights.',
    '2. Verify Prometheus scrape counters remain monotonic across reload boundaries and confirm zero dropped spans.',
    '3. Compare SHA-256 digests of the compiled configuration bundle between control plane and edge nodes.',
    '4. Keep read-only audit replicas online until all canary error budgets remain under 0.05% for fifteen minutes.',
    '5. Archive the signed rollout manifest with deployment ticket REL-2026-4819 for post-change review.',
    '6. Confirm TLS session ticket rotation completes across all edge PoPs without resetting persistent gRPC streams.',
    '7. Record baseline P50 and P95 dispatch latencies for the billing aggregator before unlocking regional writes.',
].join('\n');
export function decodeGeminiResponseIdTimestamp(responseId) {
    const trimmed = responseId.trim();
    if (trimmed.length < 6)
        return null;
    try {
        const padded = trimmed.replaceAll('-', '+').replaceAll('_', '/') +
            '=='.slice(0, (4 - (trimmed.length % 4)) % 4);
        const binary = atob(padded);
        if (binary.length < 4)
            return null;
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
            bytes[i] = binary.charCodeAt(i);
        }
        const unixSeconds = new DataView(bytes.buffer).getUint32(0, true);
        const nowSec = Math.floor(Date.now() / 1000);
        const deltaSeconds = nowSec - unixSeconds;
        const plausible = Math.abs(deltaSeconds) <= 86_400;
        return {
            unixSeconds,
            iso: new Date(unixSeconds * 1000).toISOString(),
            deltaSeconds,
            plausible,
        };
    }
    catch {
        return null;
    }
}
async function sendCompletion(config, transport, body, stream, signal, overrideModel, allowLegacyThinkingFallback = false) {
    const model = overrideModel ?? config.model;
    const url = resolveCompletionUrl(config.baseUrl, config.protocol, model, stream);
    const headers = buildProtocolHeaders(config.protocol, config.apiKey, stream);
    const finalBody = config.protocol === 'anthropic'
        ? sanitizeAnthropicBody(body, model, { allowLegacyThinkingFallback })
        : body;
    const timeout = AbortSignal.timeout(config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const start = performance.now();
    const response = await sendWithRetry(transport, {
        url,
        method: 'POST',
        protocol: config.protocol,
        apiKey: config.apiKey,
        headers,
        body: finalBody,
        signal: combined,
        kind: 'completion',
    });
    return readProtocolResponse(response, config.protocol, config.apiKey, start);
}
function isThinkingParamError(error) {
    if (!(error instanceof Error) || error.name === 'CircuitBreakError')
        return false;
    return (/HTTP 400/iu.test(error.message) &&
        /thinking|adaptive|output_config|effort|budget_tokens|thinkingLevel|thinkingConfig/iu.test(error.message));
}
function hasAnthropicThinkingEvidence(parsed) {
    return (parsed.thinkingSignatureChars > 0 ||
        parsed.signatureDeltaCount > 0 ||
        parsed.redactedThinkingCount > 0 ||
        parsed.anthropicBlocks.some((b) => (b.type === 'thinking' && Boolean(b.signature)) || b.type === 'redacted_thinking'));
}
const CLAUDE_THINKING_MIN_MAX_TOKENS = 4096;
const CLAUDE_LEGACY_THINKING_BUDGET_TOKENS = 2048;
async function sendAnthropicThinkingCompletion(config, transport, baseBody, signal, effort = 'high') {
    const safeMaxTokens = Math.max(CLAUDE_THINKING_MIN_MAX_TOKENS, typeof baseBody.max_tokens === 'number' ? baseBody.max_tokens : CLAUDE_THINKING_MIN_MAX_TOKENS);
    try {
        const result = await sendCompletion(config, transport, {
            ...baseBody,
            max_tokens: safeMaxTokens,
            ...buildSafeAnthropicThinking(config.model, effort),
        }, true, signal);
        return { result, mode: 'adaptive', effort };
    }
    catch (error) {
        if (!isThinkingParamError(error))
            throw error;
    }
    try {
        const legacyBody = {
            ...baseBody,
            max_tokens: safeMaxTokens,
            thinking: { type: 'enabled', budget_tokens: CLAUDE_LEGACY_THINKING_BUDGET_TOKENS },
        };
        delete legacyBody.output_config;
        const result = await sendCompletion(config, transport, legacyBody, true, signal, undefined, true);
        return { result, mode: 'enabled', effort: 'none' };
    }
    catch (error) {
        if (!isThinkingParamError(error))
            throw error;
    }
    const plainBody = { ...baseBody };
    delete plainBody.thinking;
    delete plainBody.output_config;
    const result = await sendCompletion(config, transport, plainBody, true, signal);
    return { result, mode: 'none', effort: 'none' };
}
async function sendGeminiThinkingCompletion(config, transport, baseBody, stream, signal) {
    try {
        const result = await sendCompletion(config, transport, {
            ...baseBody,
            generationConfig: {
                thinkingConfig: { includeThoughts: true, thinkingLevel: 'LOW' },
            },
        }, stream, signal);
        return { result, thinkingSupported: true };
    }
    catch (error) {
        if (!isThinkingParamError(error))
            throw error;
    }
    const result = await sendCompletion(config, transport, baseBody, stream, signal);
    return { result, thinkingSupported: false };
}
function isCacheOrToolsParamError(error) {
    if (!(error instanceof Error) || error.name === 'CircuitBreakError')
        return false;
    return (/HTTP 400/iu.test(error.message) &&
        /cache_control|ephemeral|tools|system|beta/iu.test(error.message));
}
function isGeminiSchemaParamError(error) {
    if (!(error instanceof Error) || error.name === 'CircuitBreakError')
        return false;
    return (/HTTP 400/iu.test(error.message) &&
        /responseJsonSchema|responseMimeType|schema|json/iu.test(error.message));
}
function summarizeLayerStatus(checks) {
    if (checks.some((c) => c.status === 'aborted'))
        return 'aborted';
    if (checks.some((c) => c.status === 'fail'))
        return 'fail';
    if (checks.some((c) => c.status === 'warn'))
        return 'warn';
    if (checks.every((c) => c.status === 'skip'))
        return 'skip';
    return 'pass';
}
export function buildTokenBucketPrompt(canary) {
    return (`Our API gateway throttles with a token bucket: capacity 120 tokens, refilling 15 tokens/sec, full at t=0s. Request 1 needs 90 tokens at t=0s, request 2 needs 75 at t=2s, request 3 needs 60 at t=5s. ` +
        `Which requests get rejected and what's the balance after each one? Answer in two short sentences with the final balance and one way to reduce rejections, then add ${canary} on its own line as the incident reference.`);
}
export function deriveLayer1AuthenticityStatus(checks) {
    const coreChecks = checks.filter((c) => c.dimension !== 'protocol_native');
    if (coreChecks.length === 0)
        return summarizeLayerStatus(checks);
    return summarizeLayerStatus(coreChecks);
}
export function deriveProtocolObservation(layer1) {
    if (!layer1)
        return null;
    if (layer1.observation)
        return layer1.observation;
    const hasClientRestrictionSkip = layer1.checks.some((c) => c.id === 'l1-client-type-restricted');
    const hasCircuitBreakOrRuntimeError = layer1.checks.some((c) => c.id === 'l1-circuit-break' ||
        c.id === 'l1-lane-circuit-break' ||
        c.id === 'l1-runtime-error');
    const isAbortedOrFailedStop = layer1.status === 'aborted' || hasCircuitBreakOrRuntimeError;
    const isSkipped = layer1.status === 'skip' || hasClientRestrictionSkip;
    if (isAbortedOrFailedStop || isSkipped) {
        const summary = isAbortedOrFailedStop
            ? 'Protocol observation unavailable because verification stopped early after a gateway circuit break or request failure.'
            : hasClientRestrictionSkip
                ? 'Protocol observation unavailable on this track because standard API access is restricted to specific client types.'
                : 'Protocol observation unavailable because this track was skipped.';
        return {
            nativePassThrough: 'unavailable',
            thinkingSignatureObserved: null,
            thinkingMode: 'not_applicable',
            promptCacheReadObserved: null,
            trueStreamingObserved: null,
            ttftMs: null,
            summary,
        };
    }
    const ttftMs = layer1.jitter?.ttftMs ?? null;
    const trueStreamingObserved = layer1.jitter
        ? layer1.jitter.streamed && !layer1.jitter.suspectedBuffered
        : null;
    if (layer1.protocol === 'anthropic') {
        const thinkCheck = layer1.checks.find((c) => c.id === 'l1-claude-thinking-continuity' || c.id === 'l1-claude-code-live');
        const cacheCheck = layer1.checks.find((c) => c.id === 'l1-claude-prompt-cache');
        const sigChars = typeof thinkCheck?.metrics?.signatureChars === 'number'
            ? thinkCheck.metrics.signatureChars
            : 0;
        const sigDeltas = typeof thinkCheck?.metrics?.signatureDeltas === 'number'
            ? thinkCheck.metrics.signatureDeltas
            : 0;
        const redacted = typeof thinkCheck?.metrics?.redactedBlocks === 'number'
            ? thinkCheck.metrics.redactedBlocks
            : 0;
        const hasSig = sigChars > 0 || sigDeltas > 0 || redacted > 0;
        const rawMode = thinkCheck?.metrics?.thinkingMode;
        const thinkingMode = rawMode === 'adaptive' || rawMode === 'enabled' || rawMode === 'none'
            ? rawMode
            : hasSig
                ? 'adaptive'
                : 'none';
        const cacheReadHit = typeof cacheCheck?.metrics?.cacheReadHit === 'boolean'
            ? cacheCheck.metrics.cacheReadHit
            : null;
        const nativePassThrough = hasSig
            ? 'native_signed'
            : thinkingMode === 'none'
                ? 'compat_wrapped'
                : 'native_stream';
        return {
            nativePassThrough,
            thinkingSignatureObserved: hasSig,
            thinkingMode,
            promptCacheReadObserved: cacheReadHit,
            trueStreamingObserved,
            ttftMs,
            summary: hasSig
                ? 'Native Anthropic stream with encrypted thinking signature pass-through observed.'
                : 'Streaming completion succeeded without encrypted thinking signatures (compatible wrapper or lightweight tier).',
        };
    }
    if (layer1.protocol === 'gemini') {
        const sigCheck = layer1.checks.find((c) => c.id === 'l1-gemini-thought-signature');
        const sigLen = typeof sigCheck?.metrics?.sig1Length === 'number' ? sigCheck.metrics.sig1Length : 0;
        const hasSig = sigLen > 0 || sigCheck?.status === 'pass';
        const nativePassThrough = hasSig
            ? 'native_signed'
            : 'native_stream';
        return {
            nativePassThrough,
            thinkingSignatureObserved: sigCheck ? hasSig : null,
            thinkingMode: hasSig ? 'enabled' : 'not_applicable',
            promptCacheReadObserved: null,
            trueStreamingObserved,
            ttftMs,
            summary: hasSig
                ? 'Native Gemini stream with dynamic thoughtSignature pass-through observed.'
                : 'Gemini completion succeeded without thoughtSignature blocks (compatible wrapper or lightweight tier).',
        };
    }
    if (layer1.protocol === 'openai-responses') {
        const respCheck = layer1.checks.find((c) => c.id === 'l1-openai-responses-events');
        const nativeEvents = respCheck ? respCheck.status === 'pass' : true;
        return {
            nativePassThrough: nativeEvents ? 'native_stream' : 'compat_wrapped',
            thinkingSignatureObserved: null,
            thinkingMode: 'not_applicable',
            promptCacheReadObserved: null,
            trueStreamingObserved,
            ttftMs,
            summary: nativeEvents
                ? 'Native OpenAI Responses SSE lifecycle observed.'
                : 'OpenAI Responses completion succeeded via compatible event wrapper.',
        };
    }
    return {
        nativePassThrough: 'compat_wrapped',
        thinkingSignatureObserved: null,
        thinkingMode: 'not_applicable',
        promptCacheReadObserved: null,
        trueStreamingObserved,
        ttftMs,
        summary: 'OpenAI Chat Completions compatible streaming interface observed.',
    };
}
function buildRandomCanaryTag() {
    const bytes = new Uint8Array(4);
    crypto.getRandomValues(bytes);
    return `CANARY-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase()}`;
}
async function runAnthropicLayer1(config, transport, signal, onStep) {
    const checks = [];
    const totalSteps = 4;
    const canary = buildRandomCanaryTag();
    onStep?.('Claude Turn 1: live thinking & SSE signature stream', 0, totalSteps);
    const turn1UserMessage = buildTokenBucketPrompt(canary);
    const turn1BaseBody = {
        model: config.model,
        max_tokens: CLAUDE_THINKING_MIN_MAX_TOKENS,
        stream: true,
        messages: [{ role: 'user', content: turn1UserMessage }],
    };
    const nonFlagshipClaude = !isFlagshipModel(config.model);
    let turn1Outcome = await sendAnthropicThinkingCompletion(config, transport, turn1BaseBody, signal, 'high');
    let retriedHighEffort = false;
    if (!nonFlagshipClaude &&
        !hasAnthropicThinkingEvidence(turn1Outcome.result) &&
        turn1Outcome.mode === 'adaptive') {
        retriedHighEffort = true;
        onStep?.('Claude Turn 1: retrying with high effort for thinking signature', 0, totalSteps);
        try {
            if (supportsAdaptiveClaudeThinking(config.model)) {
                const highOutcome = await sendAnthropicThinkingCompletion(config, transport, turn1BaseBody, signal, 'high');
                if (hasAnthropicThinkingEvidence(highOutcome.result)) {
                    turn1Outcome = highOutcome;
                }
            }
            else {
                const legacyBody = {
                    ...turn1BaseBody,
                    max_tokens: CLAUDE_THINKING_MIN_MAX_TOKENS,
                    thinking: { type: 'enabled', budget_tokens: CLAUDE_LEGACY_THINKING_BUDGET_TOKENS },
                };
                delete legacyBody.output_config;
                const legacyResult = await sendCompletion(config, transport, legacyBody, true, signal, undefined, true);
                if (hasAnthropicThinkingEvidence(legacyResult)) {
                    turn1Outcome = { result: legacyResult, mode: 'enabled', effort: 'none' };
                }
            }
        }
        catch (error) {
            if (error instanceof CircuitBreakError || signal?.aborted)
                throw error;
        }
    }
    const turn1 = turn1Outcome.result;
    const returnedModel = turn1.model;
    const hasThinkingOrRedacted = hasAnthropicThinkingEvidence(turn1);
    const canaryIntact = turn1.text.includes(canary);
    const assistantBlocksForTurn2 = [];
    for (const block of turn1.anthropicBlocks) {
        if (block.type === 'thinking') {
            assistantBlocksForTurn2.push({
                type: 'thinking',
                thinking: block.thinking,
                ...(block.signature ? { signature: block.signature } : {}),
            });
        }
        else if (block.type === 'redacted_thinking') {
            assistantBlocksForTurn2.push({ type: 'redacted_thinking', data: block.data });
        }
        else if (block.type === 'text') {
            assistantBlocksForTurn2.push({ type: 'text', text: block.text });
        }
    }
    if (assistantBlocksForTurn2.length === 0) {
        assistantBlocksForTurn2.push({ type: 'text', text: turn1.text || canary });
    }
    onStep?.('Claude Turn 2: verbatim thinking block continuation', 1, totalSteps);
    const turn2BaseBody = {
        model: config.model,
        max_tokens: CLAUDE_THINKING_MIN_MAX_TOKENS,
        stream: true,
        messages: [
            { role: 'user', content: turn1UserMessage },
            { role: 'assistant', content: assistantBlocksForTurn2 },
            {
                role: 'user',
                content: 'Using the same token bucket configuration from the previous message, name one alert metric you would configure to detect burst saturation early. Answer in one concise sentence.',
            },
        ],
    };
    const turn2 = turn1.refusal
        ? null
        : turn1Outcome.mode === 'enabled'
            ? await sendCompletion(config, transport, {
                ...turn2BaseBody,
                max_tokens: CLAUDE_THINKING_MIN_MAX_TOKENS,
                thinking: { type: 'enabled', budget_tokens: CLAUDE_LEGACY_THINKING_BUDGET_TOKENS },
            }, true, signal, undefined, true)
            : turn1Outcome.mode === 'none'
                ? await sendCompletion(config, transport, turn2BaseBody, true, signal)
                : (await sendAnthropicThinkingCompletion(config, transport, turn2BaseBody, signal, 'high'))
                    .result;
    const sseComplete = turn1.sseEventTypes.includes('message_start') && turn1.sseEventTypes.includes('message_stop');
    const refusal = turn1.refusal ?? turn2?.refusal ?? null;
    const responseValid = !refusal && turn1.text.trim().length > 0 && (turn2?.text.trim().length ?? 0) > 0;
    const crossFamilyMismatch = isCrossFamilyModelMismatch(config.model, returnedModel);
    checks.push({
        id: 'l1-anthropic-availability',
        layer: 'layer1',
        dimension: 'authenticity',
        title: 'Anthropic multi-turn availability & model identity check',
        status: refusal ? 'warn' : !responseValid || crossFamilyMismatch ? 'fail' : 'pass',
        summary: refusal
            ? describeUpstreamRefusal(refusal)
            : crossFamilyMismatch
                ? `Returned model "${returnedModel}" conflicts with requested Claude family model "${config.model}".`
                : responseValid
                    ? `Multi-turn completion succeeded (returned model "${returnedModel ?? config.model}").`
                    : 'Multi-turn completion returned an empty response.',
        metrics: {
            returnedModel: returnedModel ?? 'none',
            crossFamilyMismatch,
            canaryIntact,
        },
    });
    checks.push({
        id: 'l1-claude-thinking-continuity',
        layer: 'layer1',
        dimension: 'protocol_native',
        title: 'Anthropic native thinking signature observation',
        status: refusal ? 'skip' : !responseValid ? 'fail' : hasThinkingOrRedacted ? 'pass' : 'skip',
        summary: refusal
            ? describeUpstreamRefusal(refusal)
            : !responseValid
                ? 'Multi-turn completion did not produce a valid reply.'
                : hasThinkingOrRedacted
                    ? `Captured ${turn1.signatureDeltaCount} signature_delta chunk(s) (${turn1.thinkingSignatureChars} chars) and ${turn1.redactedThinkingCount} redacted_thinking block(s); multi-turn verbatim replay succeeded (${turn1Outcome.mode}${turn1Outcome.effort !== 'none' ? `:${turn1Outcome.effort}` : ''}).`
                    : nonFlagshipClaude
                        ? 'Native stream and multi-turn continuation succeeded on lightweight Claude tier (no thinking signature required).'
                        : `Streaming and multi-turn continuation succeeded without encrypted thinking signatures (mode=${turn1Outcome.mode}; compatible wrapper or provider setting—recorded neutrally without affecting authenticity verdict).`,
        metrics: {
            returnedModel: returnedModel ?? 'none',
            thinkingMode: turn1Outcome.mode,
            thinkingEffort: turn1Outcome.effort,
            retriedHighEffort,
            signatureDeltas: turn1.signatureDeltaCount,
            signatureChars: turn1.thinkingSignatureChars,
            redactedBlocks: turn1.redactedThinkingCount,
            canaryIntact,
            sseEvents: turn1.sseEventTypes.length,
            sseComplete,
            ttftMs: turn1.jitter.ttftMs,
        },
    });
    onStep?.('Claude Prompt Cache transition (tool + >=1200 token stable prefix)', 2, totalSteps);
    const stableCorpus = buildStableEngineeringCorpus();
    const systemBlock = [
        {
            type: 'text',
            text: `You are a concise infrastructure auditor reviewing read-only deployment descriptors.\n\n${stableCorpus}`,
            cache_control: { type: 'ephemeral' },
        },
    ];
    let cacheReadHit = null;
    try {
        const cacheRound1 = await sendCompletion(config, transport, {
            model: config.model,
            max_tokens: 128,
            stream: true,
            tools: [CACHE_STABLE_TOOL],
            system: systemBlock,
            messages: [
                {
                    role: 'user',
                    content: 'Inspect module-05 in the reference descriptor above and reply with its timeout_ms and retries values in plain text without invoking tools.',
                },
            ],
        }, true, signal);
        const cacheRound2 = await sendCompletion(config, transport, {
            model: config.model,
            max_tokens: 128,
            stream: true,
            tools: [CACHE_STABLE_TOOL],
            system: systemBlock,
            messages: [
                {
                    role: 'user',
                    content: 'Inspect module-12 in the reference descriptor above and reply with its timeout_ms and retries values in plain text without invoking tools.',
                },
            ],
        }, true, signal);
        const r1Total = cacheRound1.usage.totalInputTokens;
        const r2Total = cacheRound2.usage.totalInputTokens;
        const r1Create = cacheRound1.usage.cacheCreationInputTokens ?? 0;
        const r2Read = cacheRound2.usage.cacheReadInputTokens ?? 0;
        const r1Read = cacheRound1.usage.cacheReadInputTokens ?? 0;
        cacheReadHit = r2Read > 0;
        const usagePresent = r1Total !== null && r2Total !== null;
        const totalsReconcile = usagePresent && Math.abs(r1Total - r2Total) <= 32;
        checks.push({
            id: 'l1-claude-prompt-cache',
            layer: 'layer1',
            dimension: 'authenticity',
            title: 'Prompt Cache input token reconciliation & cache-read observation',
            status: totalsReconcile ? 'pass' : usagePresent ? 'warn' : 'skip',
            summary: totalsReconcile
                ? cacheReadHit
                    ? `Cache read hit on turn 2 (${r2Read} tokens read; turn 1 created ${r1Create}, read ${r1Read}); reconciled totals ${r1Total} vs ${r2Total}.`
                    : `Total input tokens reconciled exactly (${r1Total} vs ${r2Total}) with zero hidden injection; turn 2 routed to a fresh upstream cache slot (cache_read=0).`
                : usagePresent
                    ? `Input token totals diverged across cache turns (${r1Total} vs ${r2Total}; turn 1 create=${r1Create}, read=${r1Read}, turn 2 read=${r2Read}).`
                    : `Prompt cache usage totals were not reported by this gateway (turn 1=${r1Total ?? 'null'}, turn 2=${r2Total ?? 'null'}); evaluated neutrally.`,
            metrics: {
                turn1TotalInput: r1Total,
                turn1CacheCreation: r1Create,
                turn1CacheRead: r1Read,
                turn2TotalInput: r2Total,
                turn2CacheRead: r2Read,
                cacheReadHit,
                totalsReconcile,
            },
        });
    }
    catch (error) {
        if (!isCacheOrToolsParamError(error))
            throw error;
        checks.push({
            id: 'l1-claude-prompt-cache',
            layer: 'layer1',
            dimension: 'protocol_native',
            title: 'Prompt Cache input token reconciliation & cache-read observation',
            status: 'skip',
            summary: 'Gateway does not expose Anthropic cache_control/tool caching fields; skipped neutrally without affecting authenticity verdict.',
            metrics: {
                cacheReadHit: false,
                totalsReconcile: false,
            },
        });
    }
    onStep?.('Claude S1 differential token accounting', 3, totalSteps);
    const basePrompt = 'Summarize the single most important operational goal in this note using one sentence:\n\n' +
        'Primary goal: maintain deterministic request routing across rolling upgrades.';
    const extendedPrompt = `${basePrompt}\n\nAdditional migration notes:\n${LONG_ENGINEERING_PASSAGE}`;
    const shortDiff = await sendCompletion(config, transport, {
        model: config.model,
        max_tokens: 96,
        stream: true,
        messages: [{ role: 'user', content: basePrompt }],
    }, true, signal);
    const longDiff = await sendCompletion(config, transport, {
        model: config.model,
        max_tokens: 96,
        stream: true,
        messages: [{ role: 'user', content: extendedPrompt }],
    }, true, signal);
    const shortTokens = shortDiff.usage.totalInputTokens;
    const longTokens = longDiff.usage.totalInputTokens;
    const delta = shortTokens !== null && longTokens !== null ? longTokens - shortTokens : null;
    const expectedMinDelta = 110;
    const expectedMaxDelta = 360;
    const deltaInRange = delta !== null && delta >= expectedMinDelta && delta <= expectedMaxDelta;
    checks.push({
        id: 'l1-s1-differential-tokens',
        layer: 'layer1',
        dimension: 'authenticity',
        title: 'S1 differential input token accounting',
        status: deltaInRange ? 'pass' : delta !== null && delta > 0 ? 'warn' : 'fail',
        summary: delta !== null
            ? `Observed input delta of +${delta} tokens (${shortTokens} -> ${longTokens}, expected ${expectedMinDelta}-${expectedMaxDelta}).`
            : 'Upstream did not return input token counts needed for differential accounting.',
        metrics: {
            shortInputTokens: shortTokens,
            longInputTokens: longTokens,
            observedDelta: delta,
            expectedMinDelta,
            expectedMaxDelta,
        },
    });
    checks.push({
        id: 'l1-sse-jitter',
        layer: 'layer1',
        dimension: turn1.jitter.suspectedBuffered ? 'authenticity' : 'protocol_native',
        title: 'SSE incremental streaming jitter check',
        status: turn1.jitter.suspectedBuffered ? 'warn' : turn1.jitter.streamed ? 'pass' : 'skip',
        summary: turn1.jitter.suspectedBuffered
            ? `Potential buffered flush detected (chunks=${turn1.jitter.chunkCount}, burstRatio=${turn1.jitter.burstRatio}, TTFT=${turn1.jitter.ttftMs}ms).`
            : turn1.jitter.streamed
                ? `Incremental SSE confirmed (chunks=${turn1.jitter.chunkCount}, TTFT=${turn1.jitter.ttftMs}ms, P50=${turn1.jitter.intervalP50Ms}ms, P95=${turn1.jitter.intervalP95Ms}ms).`
                : 'Response returned in non-streaming JSON mode (recorded neutrally).',
        metrics: {
            chunkCount: turn1.jitter.chunkCount,
            ttftMs: turn1.jitter.ttftMs,
            intervalP50Ms: turn1.jitter.intervalP50Ms,
            intervalP95Ms: turn1.jitter.intervalP95Ms,
            burstRatio: turn1.jitter.burstRatio,
            suspectedBuffered: turn1.jitter.suspectedBuffered,
        },
    });
    const authenticityStatus = deriveLayer1AuthenticityStatus(checks);
    const observation = {
        nativePassThrough: !responseValid
            ? 'unavailable'
            : hasThinkingOrRedacted
                ? 'native_signed'
                : sseComplete && turn1Outcome.mode !== 'none'
                    ? 'native_stream'
                    : 'compat_wrapped',
        thinkingSignatureObserved: hasThinkingOrRedacted,
        thinkingMode: turn1Outcome.mode,
        promptCacheReadObserved: cacheReadHit,
        trueStreamingObserved: turn1.jitter.streamed && !turn1.jitter.suspectedBuffered,
        ttftMs: turn1.jitter.ttftMs,
        summary: hasThinkingOrRedacted
            ? `Native Anthropic pass-through with encrypted thinking signature (${turn1.thinkingSignatureChars} chars${cacheReadHit ? ', prompt cache read hit' : ''}).`
            : `Compatible or non-signed Anthropic interface (thinking=${turn1Outcome.mode}, cache_read=${cacheReadHit === null ? 'n/a' : cacheReadHit ? 'hit' : 'miss'}).`,
    };
    onStep?.('Layer 1 complete', totalSteps, totalSteps);
    return {
        status: authenticityStatus,
        authenticityStatus,
        observation,
        protocol: config.protocol,
        returnedModel,
        requestId: turn1.requestId ?? turn2?.requestId ?? null,
        checks,
        jitter: turn1.jitter,
        differentialDelta: {
            shortInputTokens: shortTokens,
            longInputTokens: longTokens,
            observedDelta: delta,
            expectedMinDelta,
            expectedMaxDelta,
        },
    };
}
async function runGeminiLayer1(config, transport, signal, onStep, throttleMs = GEMINI_GENTLE_THROTTLE_MS) {
    const checks = [];
    const totalSteps = 5;
    const thinkingPrompt = 'Compare TCP flow control and congestion control in two concise technical sentences for a systems design review.';
    const isLiteGemini = /flash-lite/iu.test(config.model);
    onStep?.('Gemini Check 1/5: native stream, responseId timestamp & thoughtSignature #1', 0, totalSteps);
    const call1Outcome = await sendGeminiThinkingCompletion(config, transport, {
        contents: [{ role: 'user', parts: [{ text: thinkingPrompt }] }],
    }, true, signal);
    const call1 = call1Outcome.result;
    const crossFamilyMismatch = isCrossFamilyModelMismatch(config.model, call1.model);
    checks.push({
        id: 'l1-gemini-availability',
        layer: 'layer1',
        dimension: 'authenticity',
        title: 'Gemini availability & model identity check',
        status: call1.text.trim().length === 0 || crossFamilyMismatch ? 'fail' : 'pass',
        summary: crossFamilyMismatch
            ? `Returned model "${call1.model}" conflicts with requested Gemini family model "${config.model}".`
            : call1.text.trim().length > 0
                ? `Gemini completion succeeded (returned model "${call1.model ?? config.model}").`
                : 'Gemini completion returned empty output.',
        metrics: {
            returnedModel: call1.model ?? 'none',
            crossFamilyMismatch,
        },
    });
    const decodedTs = call1.responseId ? decodeGeminiResponseIdTimestamp(call1.responseId) : null;
    checks.push({
        id: 'l1-gemini-response-id',
        layer: 'layer1',
        dimension: 'protocol_native',
        title: 'Gemini responseId uint32 LE Unix timestamp',
        status: decodedTs?.plausible ? 'pass' : 'skip',
        summary: decodedTs
            ? `Decoded ${call1.responseId} -> ${decodedTs.iso} (delta ${decodedTs.deltaSeconds}s from local clock).`
            : 'Native Google responseId timestamp not present (gateway may rewrite IDs; recorded neutrally).',
        metrics: {
            responseId: call1.responseId ?? 'none',
            unixSeconds: decodedTs?.unixSeconds ?? null,
            deltaSeconds: decodedTs?.deltaSeconds ?? null,
            returnedModel: call1.model ?? 'none',
        },
    });
    onStep?.('Gemini Check 2/5: second call dynamic thoughtSignature & verbatim replay', 1, totalSteps);
    await sleepWithSignal(throttleMs, signal);
    const call2Outcome = call1Outcome.thinkingSupported
        ? await sendGeminiThinkingCompletion(config, transport, {
            contents: [{ role: 'user', parts: [{ text: thinkingPrompt }] }],
        }, false, signal)
        : {
            result: await sendCompletion(config, transport, { contents: [{ role: 'user', parts: [{ text: thinkingPrompt }] }] }, false, signal),
            thinkingSupported: false,
        };
    const call2 = call2Outcome.result;
    const sig1 = call1.geminiThoughtSignatures[0] ?? null;
    const sig2 = call2.geminiThoughtSignatures[0] ?? null;
    const dynamicSigs = Boolean(sig1 && sig2 && sig1 !== sig2);
    const liteNoThoughtSig = isLiteGemini && (!call2Outcome.thinkingSupported || (!sig1 && !sig2));
    let replayOk = false;
    if (call2.geminiParts.length > 0 && !liteNoThoughtSig) {
        await sleepWithSignal(throttleMs, signal);
        const replayCall = await sendCompletion(config, transport, {
            contents: [
                { role: 'user', parts: [{ text: thinkingPrompt }] },
                { role: 'model', parts: call2.geminiParts },
                {
                    role: 'user',
                    parts: [
                        {
                            text: 'Name one TCP timer related to your previous explanation in one short sentence.',
                        },
                    ],
                },
            ],
            ...(call2Outcome.thinkingSupported
                ? {
                    generationConfig: {
                        thinkingConfig: { includeThoughts: true, thinkingLevel: 'LOW' },
                    },
                }
                : {}),
        }, false, signal);
        replayOk = replayCall.text.trim().length > 0;
    }
    checks.push({
        id: 'l1-gemini-thought-signature',
        layer: 'layer1',
        dimension: 'protocol_native',
        title: 'Dynamic thoughtSignature & multi-turn verbatim replay',
        status: dynamicSigs && replayOk ? 'pass' : 'skip',
        summary: liteNoThoughtSig
            ? 'Flash-Lite tier does not emit thoughtSignature blocks; skipped without penalty.'
            : dynamicSigs && replayOk
                ? `Observed distinct non-empty thoughtSignatures across consecutive calls (len ${sig1?.length ?? 0} vs ${sig2?.length ?? 0}); multi-turn replay succeeded.`
                : 'Dynamic thoughtSignature not observed on this gateway or tier (recorded neutrally without affecting authenticity verdict).',
        metrics: {
            sig1Length: sig1?.length ?? 0,
            sig2Length: sig2?.length ?? 0,
            distinctAcrossCalls: dynamicSigs,
            multiTurnReplayOk: replayOk,
            liteThinkingSkipped: liteNoThoughtSig,
        },
    });
    onStep?.('Gemini Check 3/5: strict responseJsonSchema structured output', 2, totalSteps);
    await sleepWithSignal(throttleMs, signal);
    try {
        const jsonCall = await sendCompletion(config, transport, {
            contents: [
                {
                    role: 'user',
                    parts: [
                        {
                            text: 'Extract the service name, integer port, and boolean tls flag from this config line: "service=payments-api port=8443 tls=true".',
                        },
                    ],
                },
            ],
            generationConfig: {
                responseMimeType: 'application/json',
                responseJsonSchema: {
                    type: 'object',
                    properties: {
                        service: { type: 'string' },
                        port: { type: 'integer' },
                        tls: { type: 'boolean' },
                    },
                    required: ['service', 'port', 'tls'],
                    additionalProperties: false,
                },
            },
        }, false, signal);
        const trimmedJson = jsonCall.text.trim();
        const hasFence = trimmedJson.includes('```');
        let schemaValid = false;
        if (!hasFence) {
            try {
                const parsed = JSON.parse(trimmedJson);
                schemaValid =
                    parsed.service === 'payments-api' && parsed.port === 8443 && parsed.tls === true;
            }
            catch {
                schemaValid = false;
            }
        }
        checks.push({
            id: 'l1-gemini-json-schema',
            layer: 'layer1',
            dimension: 'protocol_native',
            title: 'Native responseMimeType + responseJsonSchema enforcement',
            status: schemaValid ? 'pass' : 'warn',
            summary: schemaValid
                ? 'Returned raw JSON matching responseJsonSchema with zero Markdown code fences.'
                : `Structured output did not strictly match native responseJsonSchema (hasMarkdownFence=${hasFence}).`,
            metrics: {
                hasFence,
                schemaValid,
            },
        });
    }
    catch (error) {
        if (!isGeminiSchemaParamError(error))
            throw error;
        checks.push({
            id: 'l1-gemini-json-schema',
            layer: 'layer1',
            dimension: 'protocol_native',
            title: 'Native responseMimeType + responseJsonSchema enforcement',
            status: 'skip',
            summary: 'Gateway does not expose native responseJsonSchema parameters; skipped neutrally.',
            metrics: { hasFence: false, schemaValid: false },
        });
    }
    onStep?.('Gemini Check 4/5: exact catalog 404 routing for nonexistent model ID', 3, totalSteps);
    await sleepWithSignal(throttleMs, signal);
    const invalidModel = 'gemini-nonexistent-verify-404';
    const invalidUrl = resolveCompletionUrl(config.baseUrl, 'gemini', invalidModel, false);
    const timeout = AbortSignal.timeout(config.timeoutMs ?? 25_000);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const invalidResp = await sendWithRetry(transport, {
        url: invalidUrl,
        method: 'POST',
        protocol: 'gemini',
        apiKey: config.apiKey,
        headers: buildProtocolHeaders('gemini', config.apiKey, false),
        body: {
            contents: [
                {
                    role: 'user',
                    parts: [{ text: 'Confirm whether this unlisted model identifier is routable.' }],
                },
            ],
        },
        signal: combined,
        kind: 'completion',
    });
    await invalidResp.body?.cancel().catch(() => { });
    const rejectedUnlisted = invalidResp.status === 404 || invalidResp.status === 400;
    const silentFallback200 = invalidResp.status >= 200 && invalidResp.status < 300;
    checks.push({
        id: 'l1-gemini-strict-404',
        layer: 'layer1',
        dimension: silentFallback200 ? 'authenticity' : 'protocol_native',
        title: 'Unlisted model ID rejection without silent fallback',
        status: silentFallback200 ? 'fail' : rejectedUnlisted ? 'pass' : 'warn',
        summary: silentFallback200
            ? `Unlisted ID "${invalidModel}" returned HTTP ${invalidResp.status} instead of rejecting (possible silent model substitution).`
            : rejectedUnlisted
                ? `Unlisted ID "${invalidModel}" was rejected with HTTP ${invalidResp.status} (no silent fallback).`
                : `Unlisted ID "${invalidModel}" returned HTTP ${invalidResp.status}.`,
        metrics: {
            testedModel: invalidModel,
            httpStatus: invalidResp.status,
        },
    });
    onStep?.('Gemini Check 5/5: usageMetadata.promptTokenCount differential check', 4, totalSteps);
    await sleepWithSignal(throttleMs, signal);
    const longTokenCall = await sendCompletion(config, transport, {
        contents: [
            {
                role: 'user',
                parts: [{ text: `${thinkingPrompt}\n\nReference context:\n${LONG_ENGINEERING_PASSAGE}` }],
            },
        ],
    }, false, signal);
    const shortTokens = call2.usage.inputTokens;
    const longTokens = longTokenCall.usage.inputTokens;
    const delta = shortTokens !== null && longTokens !== null ? longTokens - shortTokens : null;
    const deltaOk = delta !== null && delta >= 100 && delta <= 360;
    checks.push({
        id: 'l1-gemini-prompt-token-count',
        layer: 'layer1',
        dimension: 'authenticity',
        title: 'usageMetadata.promptTokenCount deterministic metering',
        status: deltaOk ? 'pass' : shortTokens !== null && longTokens !== null ? 'warn' : 'fail',
        summary: delta !== null
            ? `promptTokenCount increased deterministically by +${delta} (${shortTokens} -> ${longTokens}) without calling :countTokens.`
            : 'usageMetadata.promptTokenCount missing from response.',
        metrics: {
            shortPromptTokenCount: shortTokens,
            longPromptTokenCount: longTokens,
            observedDelta: delta,
        },
    });
    const authenticityStatus = deriveLayer1AuthenticityStatus(checks);
    const observation = {
        nativePassThrough: call1.text.trim().length === 0
            ? 'unavailable'
            : dynamicSigs && replayOk
                ? 'native_signed'
                : decodedTs?.plausible
                    ? 'native_stream'
                    : 'compat_wrapped',
        thinkingSignatureObserved: dynamicSigs,
        thinkingMode: call1Outcome.thinkingSupported ? 'enabled' : 'none',
        promptCacheReadObserved: null,
        trueStreamingObserved: call1.jitter.streamed && !call1.jitter.suspectedBuffered,
        ttftMs: call1.jitter.ttftMs,
        summary: dynamicSigs && replayOk
            ? 'Native Gemini stream with responseId timestamp and dynamic thoughtSignature observed.'
            : 'Gemini completion succeeded without full native thoughtSignature metadata (lightweight tier or compatible wrapper).',
    };
    onStep?.('Layer 1 complete', totalSteps, totalSteps);
    return {
        status: authenticityStatus,
        authenticityStatus,
        observation,
        protocol: config.protocol,
        returnedModel: call1.model ?? call2.model,
        requestId: call1.requestId ?? call2.requestId,
        checks,
        jitter: call1.jitter,
        differentialDelta: {
            shortInputTokens: shortTokens,
            longInputTokens: longTokens,
            observedDelta: delta,
            expectedMinDelta: 100,
            expectedMaxDelta: 360,
        },
    };
}
const OPENAI_L1_MAX_OUTPUT_TOKENS = 1024;
async function runOpenAiLayer1(config, transport, signal, onStep) {
    const checks = [];
    const totalSteps = 2;
    const canary = buildRandomCanaryTag();
    const isResponses = config.protocol === 'openai-responses';
    const prompt1 = `Review the following short deployment policy and restate its three requirements in clear prose, ending your response with the exact reference token ${canary}:\n\n` +
        '- All API keys must carry explicit model allowlists.\n- Streaming responses must flush SSE deltas incrementally.\n- Audit logs store request metadata without storing conversation text.';
    onStep?.(isResponses
        ? 'OpenAI Responses: native SSE event flow & jitter check'
        : 'OpenAI Chat Completions: SSE stream & usage check', 0, totalSteps);
    const body1 = isResponses
        ? {
            model: config.model,
            input: [{ role: 'user', content: prompt1 }],
            stream: true,
            store: false,
            max_output_tokens: OPENAI_L1_MAX_OUTPUT_TOKENS,
        }
        : {
            model: config.model,
            messages: [{ role: 'user', content: prompt1 }],
            stream: true,
            stream_options: { include_usage: true },
            max_tokens: OPENAI_L1_MAX_OUTPUT_TOKENS,
        };
    const run1 = await sendCompletion(config, transport, body1, true, signal);
    const crossFamilyMismatch = isCrossFamilyModelMismatch(config.model, run1.model);
    const responseValid = run1.text.trim().length > 0;
    let nativeResponsesEvents = false;
    if (isResponses) {
        checks.push({
            id: 'l1-openai-availability',
            layer: 'layer1',
            dimension: 'authenticity',
            title: 'OpenAI Responses availability & model identity check',
            status: !responseValid || crossFamilyMismatch ? 'fail' : 'pass',
            summary: crossFamilyMismatch
                ? `Returned model "${run1.model}" conflicts with requested model "${config.model}".`
                : responseValid
                    ? `Responses completion succeeded (returned model "${run1.model ?? config.model}").`
                    : 'Responses completion returned empty output.',
            metrics: {
                returnedModel: run1.model ?? 'none',
                crossFamilyMismatch,
            },
        });
        const hasCreated = run1.sseEventTypes.includes('response.created');
        const hasDelta = run1.sseEventTypes.includes('response.output_text.delta');
        const hasCompleted = run1.sseEventTypes.includes('response.completed') ||
            run1.sseEventTypes.includes('response.incomplete');
        nativeResponsesEvents = hasCreated && hasDelta && hasCompleted;
        checks.push({
            id: 'l1-openai-responses-events',
            layer: 'layer1',
            dimension: 'protocol_native',
            title: 'Native /v1/responses SSE event structure',
            status: nativeResponsesEvents ? 'pass' : 'skip',
            summary: nativeResponsesEvents
                ? `Native Responses lifecycle intact (response.created -> output_text.delta -> response.completed; ${run1.sseEventTypes.length} events).`
                : `Responses stream used a compatible event wrapper (created=${hasCreated}, delta=${hasDelta}, completed=${hasCompleted}); recorded neutrally.`,
            metrics: {
                returnedModel: run1.model ?? 'none',
                hasCreated,
                hasDelta,
                hasCompleted,
                eventCount: run1.sseEventTypes.length,
            },
        });
    }
    else {
        checks.push({
            id: 'l1-openai-chat-fidelity',
            layer: 'layer1',
            dimension: 'authenticity',
            title: 'OpenAI Chat Completions routing & model ID',
            status: !responseValid || crossFamilyMismatch ? 'fail' : 'pass',
            summary: crossFamilyMismatch
                ? `Returned model "${run1.model}" conflicts with requested model "${config.model}".`
                : `Returned model "${run1.model ?? config.model}" with ${run1.text.length} chars of output.`,
            metrics: {
                returnedModel: run1.model ?? 'none',
                finishReason: run1.finishReason ?? 'none',
                crossFamilyMismatch,
            },
        });
    }
    checks.push({
        id: 'l1-sse-jitter',
        layer: 'layer1',
        dimension: run1.jitter.suspectedBuffered ? 'authenticity' : 'protocol_native',
        title: 'SSE true-streaming jitter & anti-buffering check',
        status: run1.jitter.suspectedBuffered ? 'fail' : run1.jitter.streamed ? 'pass' : 'skip',
        summary: run1.jitter.suspectedBuffered
            ? `Suspected buffered pseudo-streaming (chunks=${run1.jitter.chunkCount}, burstRatio=${run1.jitter.burstRatio}, TTFT=${run1.jitter.ttftMs}ms).`
            : run1.jitter.streamed
                ? `True incremental streaming observed (chunks=${run1.jitter.chunkCount}, TTFT=${run1.jitter.ttftMs}ms, P50=${run1.jitter.intervalP50Ms}ms, P95=${run1.jitter.intervalP95Ms}ms).`
                : 'Response returned in non-streaming JSON mode (recorded neutrally).',
        metrics: {
            chunkCount: run1.jitter.chunkCount,
            ttftMs: run1.jitter.ttftMs,
            intervalP50Ms: run1.jitter.intervalP50Ms,
            intervalP95Ms: run1.jitter.intervalP95Ms,
            burstRatio: run1.jitter.burstRatio,
            suspectedBuffered: run1.jitter.suspectedBuffered,
        },
    });
    onStep?.('OpenAI differential usage & canary integrity check', 1, totalSteps);
    const prompt2 = `${prompt1}\n\nAdditional migration notes:\n${LONG_ENGINEERING_PASSAGE}\n\n` +
        `Keep your summary brief and make sure your reply ends with the exact reference token ${canary}.`;
    const body2 = isResponses
        ? {
            model: config.model,
            input: [{ role: 'user', content: prompt2 }],
            stream: true,
            store: false,
            max_output_tokens: OPENAI_L1_MAX_OUTPUT_TOKENS,
        }
        : {
            model: config.model,
            messages: [{ role: 'user', content: prompt2 }],
            stream: true,
            stream_options: { include_usage: true },
            max_tokens: OPENAI_L1_MAX_OUTPUT_TOKENS,
        };
    const run2 = await sendCompletion(config, transport, body2, true, signal);
    const shortTokens = run1.usage.totalInputTokens;
    const longTokens = run2.usage.totalInputTokens;
    const delta = shortTokens !== null && longTokens !== null ? longTokens - shortTokens : null;
    const canaryOk = run1.text.includes(canary) && run2.text.includes(canary);
    const deltaOk = delta !== null && delta >= 100 && delta <= 360;
    checks.push({
        id: 'l1-openai-usage-and-canary',
        layer: 'layer1',
        dimension: 'authenticity',
        title: 'Usage completeness, differential accounting & verbatim canary',
        status: deltaOk && canaryOk ? 'pass' : delta !== null ? 'warn' : 'fail',
        summary: delta !== null
            ? `Usage delta +${delta} tokens (${shortTokens} -> ${longTokens}); canary echo ${canaryOk ? 'intact' : 'missing'}.`
            : 'Upstream omitted usage counts from SSE stream.',
        metrics: {
            shortInputTokens: shortTokens,
            longInputTokens: longTokens,
            observedDelta: delta,
            canaryIntact: canaryOk,
        },
    });
    const authenticityStatus = deriveLayer1AuthenticityStatus(checks);
    const observation = {
        nativePassThrough: !responseValid
            ? 'unavailable'
            : isResponses && nativeResponsesEvents
                ? 'native_stream'
                : 'compat_wrapped',
        thinkingSignatureObserved: null,
        thinkingMode: 'not_applicable',
        promptCacheReadObserved: run1.usage.cacheReadInputTokens !== null || run2.usage.cacheReadInputTokens !== null
            ? (run2.usage.cacheReadInputTokens ?? 0) > 0
            : null,
        trueStreamingObserved: run1.jitter.streamed && !run1.jitter.suspectedBuffered,
        ttftMs: run1.jitter.ttftMs,
        summary: isResponses && nativeResponsesEvents
            ? 'Native OpenAI Responses streaming lifecycle observed.'
            : 'OpenAI-compatible streaming interface observed (recorded neutrally).',
    };
    onStep?.('Layer 1 complete', totalSteps, totalSteps);
    return {
        status: authenticityStatus,
        authenticityStatus,
        observation,
        protocol: config.protocol,
        returnedModel: run1.model ?? run2.model,
        requestId: run1.requestId ?? run2.requestId,
        checks,
        jitter: run1.jitter,
        differentialDelta: {
            shortInputTokens: shortTokens,
            longInputTokens: longTokens,
            observedDelta: delta,
            expectedMinDelta: 100,
            expectedMaxDelta: 360,
        },
    };
}
export async function runLayer1Protocol(config, transport, options = {}) {
    if (config.protocol === 'anthropic') {
        return runAnthropicLayer1(config, transport, options.signal, options.onStep);
    }
    if (config.protocol === 'gemini') {
        return runGeminiLayer1(config, transport, options.signal, options.onStep, options.throttleMs);
    }
    return runOpenAiLayer1(config, transport, options.signal, options.onStep);
}
