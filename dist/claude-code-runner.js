import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildChallengeSet, matchModelInLibrary, } from "./dubias/index.js";
import { buildTokenBucketPrompt, deriveLayer1AuthenticityStatus, deriveProtocolObservation, } from "./layer1-protocol.js";
import { analyzeSampleReply, buildReplacementChallenge, DEFAULT_L3_SAMPLE_RETRIES, DEFAULT_L3_SAMPLE_RETRY_DELAY_MS, evaluateFingerprintSamples, extractBaselineMeta, shouldCollectSecondFingerprintRound, } from "./layer3-fingerprint.js";
import { buildRefusedSanityResult, extractJsonAnswer, generateBoundaryCodeTask, generateNeedle16kTask, generateStateMachineTask, gradeSanityTask, summarizeSanityStatus, } from "./layer4-sanity.js";
import { DEFAULT_TIMEOUT_MS, isCrossFamilyModelMismatch, isFlagshipModel, normalizeModelId, sleepWithSignal, } from "./protocols.js";
import { CircuitBreakError, computeJitterMetrics, describeUpstreamRefusal, inspectHttpFailure, readProtocolResponse, redactSecret, } from "./sse.js";
const HOP_BY_HOP_REQUEST_HEADERS = new Set([
    'host',
    'content-length',
    'connection',
    'accept-encoding',
    'transfer-encoding',
    'keep-alive',
    'proxy-connection',
    'te',
    'trailer',
    'upgrade',
]);
const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
    'content-encoding',
    'content-length',
    'transfer-encoding',
    'connection',
    'keep-alive',
]);
export const DEFAULT_MAX_MESSAGES_REQUESTS_PER_RUN = 5;
export const DEFAULT_MAX_CONSECUTIVE_ZERO_OUTPUT = 2;
export const DEFAULT_CC_L4_RETRY_DELAY_MS = 5_000;
function readIncomingBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', (chunk) => {
            chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
        });
        req.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
        req.on('error', reject);
    });
}
function extractClientIdentity(userAgent) {
    if (!userAgent)
        return null;
    const match = /claude-cli\/[^\s;)]+/iu.exec(userAgent);
    return match ? match[0] : null;
}
function extractRequestedModel(rawBody) {
    if (rawBody.byteLength === 0)
        return null;
    try {
        const parsed = JSON.parse(new TextDecoder().decode(rawBody));
        return typeof parsed.model === 'string' && parsed.model.trim() ? parsed.model.trim() : null;
    }
    catch {
        return null;
    }
}
function buildTargetUrl(baseUrl, reqUrl) {
    const base = new URL(baseUrl);
    const cleanBasePath = base.pathname.replace(/\/+$/u, '');
    const incomingPath = reqUrl?.startsWith('/') ? reqUrl : `/${reqUrl ?? ''}`;
    if (cleanBasePath && cleanBasePath !== '/' && !incomingPath.startsWith(cleanBasePath)) {
        return `${base.origin}${cleanBasePath}${incomingPath}`;
    }
    return `${base.origin}${incomingPath}`;
}
function isMessagesEndpoint(path) {
    try {
        const pathname = new URL(path, 'http://127.0.0.1').pathname.replace(/\/+$/u, '');
        return pathname.endsWith('/messages');
    }
    catch {
        return false;
    }
}
function isZeroOutputCompletion(parsed) {
    return Boolean(parsed && !parsed.refusal && parsed.usage.outputTokens === 0 && parsed.text.trim().length === 0);
}
function findUpstreamRefusal(exchanges) {
    return exchanges.find((e) => e.parsed?.refusal)?.parsed?.refusal ?? null;
}
export async function startTransparentAnthropicProxy(options) {
    const fetchImpl = options.fetchImpl ?? fetch;
    const maxMessagesRequestsPerRun = Math.max(1, options.maxMessagesRequestsPerRun ?? DEFAULT_MAX_MESSAGES_REQUESTS_PER_RUN);
    const maxConsecutiveZeroOutput = Math.max(1, options.maxConsecutiveZeroOutput ?? DEFAULT_MAX_CONSECUTIVE_ZERO_OUTPUT);
    const captured = [];
    const inFlight = new Set();
    const consecutiveZeroOutputByModel = new Map();
    let messagesRequestCount = 0;
    let activeGuardEvent = null;
    let runGuardListener = null;
    const triggerLocalGuard = (event) => {
        if (!activeGuardEvent) {
            activeGuardEvent = event;
        }
        options.onLocalGuardTriggered?.(event);
        runGuardListener?.(event);
        return activeGuardEvent;
    };
    const respondLocalGuard429 = (res, params) => {
        const exchange = {
            method: params.method,
            path: params.path,
            requestedModel: params.requestedModel,
            clientIdentity: params.clientIdentity,
            status: 429,
            requestHeaders: params.snapshotHeaders,
            parsed: null,
            circuitBreak: null,
            errorText: params.guardEvent.message,
            localGuardBlocked: true,
        };
        captured.push(exchange);
        options.onCapturedExchange?.(exchange);
        if (!res.headersSent) {
            res.writeHead(429, {
                'content-type': 'application/json',
                'x-xiu-local-guard': params.guardEvent.reason,
            });
        }
        res.end(JSON.stringify({
            type: 'error',
            error: {
                type: 'local_proxy_guard',
                message: params.guardEvent.message,
            },
        }));
    };
    const server = createServer((req, res) => {
        const task = (async () => {
            const startedAt = performance.now();
            const method = req.method ?? 'POST';
            const path = req.url ?? '/v1/messages';
            const rawBody = method === 'GET' || method === 'HEAD' ? new Uint8Array(0) : await readIncomingBody(req);
            const requestedModel = extractRequestedModel(rawBody);
            const forwardHeaders = new Headers();
            const snapshotHeaders = {};
            for (const [key, value] of Object.entries(req.headers)) {
                const lower = key.toLowerCase();
                if (HOP_BY_HOP_REQUEST_HEADERS.has(lower) || value === undefined)
                    continue;
                const joined = Array.isArray(value) ? value.join(', ') : value;
                forwardHeaders.set(key, joined);
                snapshotHeaders[lower] =
                    lower === 'x-api-key' || lower === 'authorization' ? '[REDACTED]' : joined;
            }
            const clientIdentity = extractClientIdentity(forwardHeaders.get('user-agent'));
            const isMessagesPost = method.toUpperCase() === 'POST' && isMessagesEndpoint(path);
            if (activeGuardEvent) {
                respondLocalGuard429(res, {
                    method,
                    path,
                    requestedModel,
                    clientIdentity,
                    snapshotHeaders,
                    guardEvent: activeGuardEvent,
                });
                runGuardListener?.(activeGuardEvent);
                return;
            }
            if (isMessagesPost) {
                if (messagesRequestCount >= maxMessagesRequestsPerRun) {
                    const guardEvent = {
                        reason: 'messages_limit',
                        message: `Local proxy guard blocked upstream /v1/messages request #${messagesRequestCount + 1} (max ${maxMessagesRequestsPerRun} per claude -p run).`,
                        model: requestedModel,
                        messagesRequestCount,
                    };
                    respondLocalGuard429(res, {
                        method,
                        path,
                        requestedModel,
                        clientIdentity,
                        snapshotHeaders,
                        guardEvent,
                    });
                    triggerLocalGuard(guardEvent);
                    return;
                }
                messagesRequestCount += 1;
            }
            const upstreamUrl = buildTargetUrl(options.targetBaseUrl, path);
            let upstream;
            try {
                upstream = await fetchImpl(upstreamUrl, {
                    method,
                    headers: forwardHeaders,
                    body: rawBody.byteLength > 0 ? Buffer.from(rawBody) : undefined,
                    redirect: 'manual',
                });
            }
            catch (error) {
                const msg = redactSecret(error instanceof Error ? error.message : String(error), options.apiKey);
                const exchange = {
                    method,
                    path,
                    requestedModel,
                    clientIdentity,
                    status: 502,
                    requestHeaders: snapshotHeaders,
                    parsed: null,
                    circuitBreak: null,
                    errorText: msg,
                };
                captured.push(exchange);
                options.onCapturedExchange?.(exchange);
                if (!res.headersSent) {
                    res.writeHead(502, { 'content-type': 'application/json' });
                }
                res.end(JSON.stringify({ error: { type: 'proxy_error', message: msg } }));
                return;
            }
            const responseHeaders = {};
            upstream.headers.forEach((value, key) => {
                if (!HOP_BY_HOP_RESPONSE_HEADERS.has(key.toLowerCase())) {
                    responseHeaders[key] = value;
                }
            });
            res.writeHead(upstream.status, responseHeaders);
            const chunks = [];
            const chunkTimestamps = [];
            if (upstream.body) {
                const reader = upstream.body.getReader();
                try {
                    while (true) {
                        const { done, value } = await reader.read();
                        if (done)
                            break;
                        if (value && value.byteLength > 0) {
                            chunkTimestamps.push(performance.now());
                            chunks.push(value);
                            res.write(value);
                        }
                    }
                }
                finally {
                    reader.releaseLock();
                }
            }
            res.end();
            const endedAt = performance.now();
            const combined = Buffer.concat(chunks.map((c) => Buffer.from(c)));
            const mirrorHeaders = new Headers(upstream.headers);
            let parsed = null;
            let circuitBreak = null;
            let errorText = null;
            if (!upstream.ok) {
                const bodyText = combined.toString('utf8');
                circuitBreak = inspectHttpFailure(upstream.status, mirrorHeaders, bodyText, 'anthropic', options.apiKey);
                errorText = redactSecret(bodyText.trim().slice(0, 400), options.apiKey);
            }
            else {
                try {
                    const mirrorResp = new Response(combined, {
                        status: upstream.status,
                        headers: mirrorHeaders,
                    });
                    const baseParsed = await readProtocolResponse(mirrorResp, 'anthropic', options.apiKey, startedAt);
                    const isSse = (mirrorHeaders.get('content-type') ?? '')
                        .toLowerCase()
                        .includes('text/event-stream');
                    parsed =
                        chunkTimestamps.length > 0
                            ? {
                                ...baseParsed,
                                jitter: computeJitterMetrics(isSse, startedAt, chunkTimestamps, endedAt),
                            }
                            : baseParsed;
                }
                catch (error) {
                    errorText = redactSecret(error instanceof Error ? error.message : String(error), options.apiKey);
                }
            }
            const exchange = {
                method,
                path,
                requestedModel,
                clientIdentity,
                status: upstream.status,
                requestHeaders: snapshotHeaders,
                parsed,
                circuitBreak,
                errorText,
            };
            captured.push(exchange);
            options.onCapturedExchange?.(exchange);
            if (circuitBreak) {
                triggerLocalGuard({
                    reason: 'upstream_circuit_break',
                    message: circuitBreak.message,
                    model: requestedModel ?? parsed?.model ?? null,
                    messagesRequestCount,
                });
            }
            else if (isMessagesPost && upstream.ok && parsed?.refusal) {
                triggerLocalGuard({
                    reason: 'upstream_refusal',
                    message: `Local proxy guard stopped Claude Code retries: ${describeUpstreamRefusal(parsed.refusal)}`,
                    model: requestedModel ?? parsed.model,
                    messagesRequestCount,
                });
            }
            else if (isMessagesPost) {
                const rawModel = requestedModel ?? parsed?.model ?? null;
                const modelKey = rawModel ? normalizeModelId(rawModel) : null;
                if (modelKey) {
                    if (upstream.ok && isZeroOutputCompletion(parsed)) {
                        const nextCount = (consecutiveZeroOutputByModel.get(modelKey) ?? 0) + 1;
                        consecutiveZeroOutputByModel.set(modelKey, nextCount);
                        if (nextCount >= maxConsecutiveZeroOutput) {
                            triggerLocalGuard({
                                reason: 'consecutive_zero_output',
                                message: `Local proxy guard stopped retry loop after ${nextCount} consecutive 0-token empty responses for ${rawModel}.`,
                                model: rawModel,
                                messagesRequestCount,
                            });
                        }
                    }
                    else {
                        consecutiveZeroOutputByModel.set(modelKey, 0);
                    }
                }
            }
        })();
        inFlight.add(task);
        void task.finally(() => {
            inFlight.delete(task);
        });
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.removeListener('error', reject);
            resolve();
        });
    });
    const address = server.address();
    return {
        origin: `http://127.0.0.1:${address.port}`,
        port: address.port,
        exchanges: captured,
        waitForIdle: async () => {
            while (inFlight.size > 0) {
                await Promise.all([...inFlight]);
            }
        },
        clearExchanges: () => {
            captured.length = 0;
            messagesRequestCount = 0;
            consecutiveZeroOutputByModel.clear();
            activeGuardEvent = null;
        },
        setRunGuardListener: (listener) => {
            runGuardListener = listener;
        },
        getRunMessagesRequestCount: () => messagesRequestCount,
        getLastGuardEvent: () => activeGuardEvent,
        close: () => new Promise((resolve, reject) => {
            server.close((err) => {
                if (err)
                    reject(err);
                else
                    resolve();
            });
            server.closeAllConnections?.();
        }),
    };
}
export async function detectClaudeCliVersion(claudeCliPath = process.env.CLAUDE_CLI || 'claude', spawnImpl = spawn) {
    return new Promise((resolve) => {
        let stdout = '';
        let settled = false;
        const done = (available, version) => {
            if (settled)
                return;
            settled = true;
            resolve({ available, version });
        };
        try {
            const child = spawnImpl(claudeCliPath, ['--version'], {
                cwd: tmpdir(),
                env: process.env,
                stdio: ['ignore', 'pipe', 'pipe'],
            });
            const timer = setTimeout(() => {
                child.kill('SIGTERM');
                done(false, null);
            }, 10_000);
            child.stdout?.on('data', (d) => {
                stdout += String(d);
            });
            child.on('error', () => {
                clearTimeout(timer);
                done(false, null);
            });
            child.on('close', (code) => {
                clearTimeout(timer);
                if (code === 0) {
                    const line = stdout.trim().split(/\r?\n/u)[0] ?? '';
                    done(true, line || 'installed');
                }
                else {
                    done(false, null);
                }
            });
        }
        catch {
            done(false, null);
        }
    });
}
export function buildClaudeCliArgs(model, prompt, effort) {
    const args = ['-p', '--model', model];
    if (effort) {
        args.push('--effort', effort);
    }
    args.push('--no-session-persistence', '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}', '--output-format', 'text', prompt);
    return args;
}
export function buildClaudeCliEnv(proxyOrigin, apiKey) {
    const env = { ...process.env };
    delete env.ANTHROPIC_API_KEY;
    delete env.CLAUDE_CODE_SIMPLE;
    env.ANTHROPIC_BASE_URL = proxyOrigin;
    env.ANTHROPIC_AUTH_TOKEN = apiKey;
    env.DISABLE_TELEMETRY = '1';
    env.DISABLE_ERROR_REPORTING = '1';
    env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1';
    return env;
}
function selectPrimaryExchange(exchanges, targetModel) {
    const messageExchanges = exchanges.filter((e) => e.path.includes('/messages'));
    const pool = messageExchanges.length > 0 ? messageExchanges : exchanges;
    if (pool.length === 0)
        return null;
    const normalizedTarget = normalizeModelId(targetModel);
    const breaker = pool.find((e) => e.circuitBreak !== null);
    if (breaker)
        return breaker;
    const matchingModel = pool.filter((e) => e.requestedModel !== null &&
        (normalizeModelId(e.requestedModel) === normalizedTarget ||
            normalizeModelId(e.requestedModel).startsWith(normalizedTarget)));
    const preferredPool = matchingModel.length > 0 ? matchingModel : pool;
    const okWithTextAndSig = [...preferredPool]
        .reverse()
        .find((e) => e.status >= 200 &&
        e.status < 300 &&
        e.parsed !== null &&
        e.parsed.text.trim().length > 0 &&
        hasParsedSignatureEvidence(e.parsed));
    if (okWithTextAndSig)
        return okWithTextAndSig;
    const okWithText = [...preferredPool]
        .reverse()
        .find((e) => e.status >= 200 && e.status < 300 && e.parsed !== null && e.parsed.text.trim().length > 0);
    if (okWithText)
        return okWithText;
    const okWithSig = [...preferredPool]
        .reverse()
        .find((e) => e.status >= 200 &&
        e.status < 300 &&
        e.parsed !== null &&
        hasParsedSignatureEvidence(e.parsed));
    if (okWithSig)
        return okWithSig;
    return preferredPool[preferredPool.length - 1] ?? null;
}
async function runSingleClaudeCliPrompt(params) {
    const tempCwd = await mkdtemp(join(tmpdir(), 'xiuai-cc-verify-'));
    params.proxy.clearExchanges();
    const args = buildClaudeCliArgs(params.model, params.prompt, params.effort);
    const env = buildClaudeCliEnv(params.proxy.origin, params.apiKey);
    try {
        let triggeredGuard = null;
        const { exitCode, stdout, stderr } = await new Promise((resolve, reject) => {
            if (params.signal?.aborted) {
                reject(params.signal.reason ?? new Error('Aborted'));
                return;
            }
            const child = params.spawnImpl(params.claudeCliPath, args, {
                cwd: tempCwd,
                env,
                stdio: ['ignore', 'pipe', 'pipe'],
            });
            let out = '';
            let err = '';
            let forceKillTimer = null;
            let childTerminated = false;
            const clearTimers = () => {
                clearTimeout(timer);
                if (forceKillTimer) {
                    clearTimeout(forceKillTimer);
                    forceKillTimer = null;
                }
            };
            const terminateChildForGuard = (event) => {
                if (!triggeredGuard) {
                    triggeredGuard = event;
                }
                if (childTerminated)
                    return;
                childTerminated = true;
                child.kill('SIGTERM');
                forceKillTimer = setTimeout(() => {
                    child.kill('SIGKILL');
                }, 1500);
                forceKillTimer.unref?.();
            };
            params.proxy.setRunGuardListener(terminateChildForGuard);
            const timer = setTimeout(() => {
                clearTimers();
                child.kill('SIGTERM');
                reject(new Error(`Claude Code CLI timed out after ${params.timeoutMs}ms`));
            }, params.timeoutMs);
            const onAbort = () => {
                clearTimers();
                child.kill('SIGTERM');
                reject(params.signal?.reason ?? new Error('Aborted'));
            };
            params.signal?.addEventListener('abort', onAbort, { once: true });
            child.stdout?.on('data', (chunk) => {
                out += String(chunk);
            });
            child.stderr?.on('data', (chunk) => {
                err += String(chunk);
            });
            child.on('error', (spawnErr) => {
                clearTimers();
                params.proxy.setRunGuardListener(null);
                params.signal?.removeEventListener('abort', onAbort);
                reject(spawnErr);
            });
            child.on('close', (code) => {
                clearTimers();
                params.proxy.setRunGuardListener(null);
                params.signal?.removeEventListener('abort', onAbort);
                resolve({ exitCode: code, stdout: out, stderr: err });
            });
        });
        await params.proxy.waitForIdle();
        const captured = [...params.proxy.exchanges];
        const exchange = selectPrimaryExchange(captured, params.model);
        const clientIdentity = exchange?.clientIdentity ??
            captured.find((e) => e.clientIdentity !== null)?.clientIdentity ??
            null;
        const localGuard = triggeredGuard ?? params.proxy.getLastGuardEvent();
        if (exchange?.circuitBreak) {
            throw new CircuitBreakError(exchange.circuitBreak);
        }
        return {
            exitCode,
            stdout: redactSecret(stdout, params.apiKey),
            stderr: redactSecret(stderr, params.apiKey),
            exchange,
            exchanges: captured,
            clientIdentity,
            localGuard,
        };
    }
    finally {
        params.proxy.setRunGuardListener(null);
        await rm(tempCwd, { recursive: true, force: true }).catch(() => { });
    }
}
function looksLikeEffortError(result) {
    const combined = `${result.stderr}\n${result.exchange?.errorText ?? ''}`;
    if (result.exchange?.status === 400 &&
        /effort|thinking|adaptive|output_config/iu.test(combined)) {
        return true;
    }
    return result.exitCode !== 0 && /--effort|effort|unsupported|unknown option/iu.test(combined);
}
async function runClaudeCliWithEffortFallback(params) {
    const first = await runSingleClaudeCliPrompt(params);
    if (!first.localGuard &&
        params.effort &&
        (first.exitCode !== 0 || (first.exchange && first.exchange.status >= 400)) &&
        looksLikeEffortError(first)) {
        const retry = await runSingleClaudeCliPrompt({ ...params, effort: undefined });
        return { invocation: retry, usedEffort: false };
    }
    return { invocation: first, usedEffort: Boolean(params.effort) };
}
function buildRandomCanaryTag() {
    const bytes = new Uint8Array(4);
    crypto.getRandomValues(bytes);
    return `CANARY-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase()}`;
}
function aggregateStatuses(statuses, circuitBreak) {
    if (circuitBreak)
        return 'aborted';
    const active = statuses.filter((s) => s !== undefined && s !== 'skip');
    if (active.length === 0)
        return 'skip';
    if (active.some((s) => s === 'fail'))
        return 'fail';
    if (active.some((s) => s === 'warn'))
        return 'warn';
    return 'pass';
}
function selectBestSanityReplyText(stdout, parsedText, extraTexts, expectedKeys) {
    const seen = new Set();
    const candidates = [];
    for (const raw of [stdout, parsedText ?? '', ...extraTexts]) {
        const trimmed = raw.trim();
        if (!trimmed || seen.has(trimmed))
            continue;
        seen.add(trimmed);
        candidates.push(trimmed);
    }
    if (candidates.length === 0)
        return '';
    let bestText = candidates[0] ?? '';
    let bestMatched = -1;
    for (const text of candidates) {
        const extracted = extractJsonAnswer(text, expectedKeys);
        if (!extracted)
            continue;
        let matched = 0;
        for (const key of expectedKeys) {
            if (key in extracted)
                matched += 1;
        }
        if (matched > bestMatched) {
            bestMatched = matched;
            bestText = text;
        }
    }
    return bestText;
}
function hasParsedSignatureEvidence(parsed) {
    return Boolean(parsed &&
        (parsed.thinkingSignatureChars > 0 ||
            parsed.signatureDeltaCount > 0 ||
            parsed.redactedThinkingCount > 0));
}
function toClaudeCodeL4Check(spec, result) {
    return {
        id: `l4-cc-${spec.kind}`,
        layer: 'layer4',
        title: spec.title,
        status: result.status,
        summary: result.summary,
        metrics: { latencyMs: result.latencyMs, reasoningObserved: result.reasoningObserved },
    };
}
function inspectClaudeCodeL4Failure(invocation, replyText, expectedKeys) {
    const status = invocation.exchange?.status ?? null;
    const detail = invocation.localGuard?.message ??
        invocation.exchange?.errorText ??
        invocation.stderr.trim() ??
        '';
    const shortDetail = detail ? `: ${detail.slice(0, 160)}` : '';
    const hasJsonReply = replyText.trim().length > 0 && extractJsonAnswer(replyText, expectedKeys) !== null;
    if (invocation.localGuard !== null) {
        if (invocation.localGuard.reason === 'upstream_circuit_break') {
            return {
                retryable: false,
                summary: `Execution error (local proxy guard upstream_circuit_break${shortDetail})`,
            };
        }
        if (!hasJsonReply) {
            return {
                retryable: true,
                summary: `Execution error (local proxy guard ${invocation.localGuard.reason}${shortDetail})`,
            };
        }
    }
    if (status !== null && status >= 500) {
        return {
            retryable: true,
            summary: `Execution error (HTTP ${status}${shortDetail})`,
        };
    }
    if (status !== null && status >= 400) {
        return {
            retryable: false,
            summary: `Execution error (HTTP ${status}${shortDetail})`,
        };
    }
    if (invocation.exitCode !== 0 &&
        (invocation.exchange === null || replyText.trim().length === 0)) {
        const exitDetail = detail || replyText.trim();
        const exitShortDetail = exitDetail ? `: ${exitDetail.slice(0, 160)}` : '';
        return {
            retryable: true,
            summary: `Execution error (CLI exit ${invocation.exitCode ?? 'unknown'}${exitShortDetail})`,
        };
    }
    if (isZeroOutputCompletion(invocation.exchange?.parsed ?? null) &&
        replyText.trim().length === 0) {
        return {
            retryable: true,
            summary: 'Execution error (upstream returned 0 output tokens with an empty completion)',
        };
    }
    return null;
}
export const CLAUDE_CODE_L3_SKIP_CHECK_ID = 'l3-claude-code-builtin-context';
export const CLAUDE_CODE_L3_SKIP_REASON = 'Claude Code CLI injects its official ~22K built-in system prompt and tool definitions, which shifts bare-prompt Dubias fingerprint calibration; bare-prompt model fingerprint attribution is covered independently by the Standard API track.';
function buildClaudeCodeSkippedLayer3(manifest) {
    return {
        status: 'skip',
        manualMode: false,
        imageMode: false,
        baseline: extractBaselineMeta(manifest),
        samples: [],
        sequenceShape: null,
        anomalousSampleIndexes: [],
        topCandidates: [],
        openSetGate: {
            decision: 'skipped',
            acceptedModel: null,
            top1Probability: null,
            top2Probability: null,
            rivalRatio: null,
            claimedInLibrary: null,
            matchedLibraryModel: null,
            confidenceThreshold: 0.75,
            rivalRatioThreshold: 1.65,
            reason: CLAUDE_CODE_L3_SKIP_REASON,
        },
        checks: [
            {
                id: CLAUDE_CODE_L3_SKIP_CHECK_ID,
                layer: 'layer3',
                title: 'Dubias bare-prompt fingerprint (covered by Standard API track)',
                status: 'skip',
                summary: CLAUDE_CODE_L3_SKIP_REASON,
            },
        ],
    };
}
export async function runClaudeCodeVerificationSuite(options) {
    const startedAt = performance.now();
    const claudeCliPath = options.claudeCliPath ?? process.env.CLAUDE_CLI ?? 'claude';
    const spawnImpl = options.spawnImpl ?? spawn;
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const flagship = isFlagshipModel(options.model);
    const maxRounds = Math.max(1, options.maxRounds ?? 2);
    const enableLayer1 = options.layers?.layer1 ?? true;
    const enableLayer2 = options.layers?.layer2 ?? true;
    const enableLayer3 = options.layers?.layer3 ?? false;
    const enableLayer4 = options.layers?.layer4 ?? flagship;
    const includeNeedle16k = options.layers?.layer4Needle16k ?? false;
    const proxy = await startTransparentAnthropicProxy({
        targetBaseUrl: options.baseUrl,
        apiKey: options.apiKey,
        fetchImpl: options.fetchImpl,
        maxMessagesRequestsPerRun: options.maxMessagesRequestsPerRun,
        maxConsecutiveZeroOutput: options.maxConsecutiveZeroOutput,
    });
    let layer1 = null;
    let layer2 = null;
    let layer3 = null;
    let layer4 = null;
    let circuitBreak = null;
    let detectedClientIdentity = null;
    let preferredEffort = 'high';
    try {
        if (enableLayer1) {
            options.onProgress?.({
                layer: 'layer1',
                step: 'Claude Code CLI live thinking & SSE signature check',
                completed: 0,
                total: 1,
            });
            const canary = buildRandomCanaryTag();
            const l1Prompt = `${buildTokenBucketPrompt(canary)} Do not invoke tools.`;
            let { invocation, usedEffort } = await runClaudeCliWithEffortFallback({
                claudeCliPath,
                model: options.model,
                prompt: l1Prompt,
                effort: 'high',
                proxy,
                apiKey: options.apiKey,
                timeoutMs,
                signal: options.signal,
                spawnImpl,
            });
            detectedClientIdentity = invocation.clientIdentity ?? detectedClientIdentity;
            if (!usedEffort) {
                preferredEffort = undefined;
            }
            let effortLabel = usedEffort ? 'high' : 'none';
            const firstExchangeOk = Boolean(invocation.exchange &&
                invocation.exchange.status >= 200 &&
                invocation.exchange.status < 300);
            if (!invocation.localGuard &&
                flagship &&
                firstExchangeOk &&
                !hasParsedSignatureEvidence(invocation.exchange?.parsed ?? null)) {
                try {
                    options.onProgress?.({
                        layer: 'layer1',
                        step: 'Claude Code CLI retrying L1 with --effort high for thinking signature',
                        completed: 0,
                        total: 1,
                    });
                    const highRun = await runClaudeCliWithEffortFallback({
                        claudeCliPath,
                        model: options.model,
                        prompt: l1Prompt,
                        effort: preferredEffort,
                        proxy,
                        apiKey: options.apiKey,
                        timeoutMs,
                        signal: options.signal,
                        spawnImpl,
                    });
                    detectedClientIdentity = highRun.invocation.clientIdentity ?? detectedClientIdentity;
                    if (!highRun.usedEffort) {
                        preferredEffort = undefined;
                    }
                    if (hasParsedSignatureEvidence(highRun.invocation.exchange?.parsed ?? null)) {
                        invocation = highRun.invocation;
                        usedEffort = highRun.usedEffort;
                        effortLabel = highRun.usedEffort ? 'high' : 'none';
                    }
                }
                catch (error) {
                    if (error instanceof CircuitBreakError)
                        throw error;
                    if (options.signal?.aborted)
                        throw error;
                }
            }
            const exchange = invocation.exchange;
            const parsed = exchange?.parsed ?? null;
            const replyText = invocation.stdout.trim() || parsed?.text || '';
            const httpOk = Boolean(exchange && exchange.status >= 200 && exchange.status < 300);
            const sseComplete = Boolean(parsed?.sseEventTypes.includes('message_start') &&
                parsed?.sseEventTypes.includes('message_stop'));
            const hasSig = hasParsedSignatureEvidence(parsed);
            const canaryIntact = replyText.includes(canary);
            const nonFlagship = !flagship;
            const zeroOutputEmpty = isZeroOutputCompletion(parsed) && replyText.trim().length === 0;
            const blockedByLocalGuard = invocation.localGuard !== null &&
                (invocation.localGuard.reason === 'consecutive_zero_output' ||
                    !httpOk ||
                    replyText.trim().length === 0);
            const refusal = findUpstreamRefusal(invocation.exchanges);
            const refusalSummary = refusal ? describeUpstreamRefusal(refusal) : null;
            const crossFamilyMismatch = isCrossFamilyModelMismatch(options.model, parsed?.model ?? null);
            const basicAvailabilityOk = Boolean(!refusal &&
                !blockedByLocalGuard &&
                !zeroOutputEmpty &&
                !crossFamilyMismatch &&
                httpOk &&
                parsed?.model &&
                (sseComplete || replyText.trim().length > 0));
            const l1FailureDetail = invocation.localGuard?.message ??
                (crossFamilyMismatch
                    ? `Returned model "${parsed?.model}" conflicts with requested Claude model "${options.model}".`
                    : zeroOutputEmpty
                        ? 'Upstream returned 0 output tokens with an empty completion.'
                        : exchange?.errorText);
            const l1FailedSummary = `Claude Code request failed (HTTP ${exchange?.status ?? 'none'}${l1FailureDetail ? `: ${l1FailureDetail}` : ''}).`;
            const l1Checks = [
                {
                    id: 'l1-claude-code-availability',
                    layer: 'layer1',
                    dimension: 'authenticity',
                    title: 'Claude Code CLI availability & model identity check',
                    status: refusal ? 'warn' : basicAvailabilityOk ? 'pass' : 'fail',
                    summary: refusalSummary ??
                        (basicAvailabilityOk
                            ? `Claude Code request succeeded via ${detectedClientIdentity ?? 'claude-cli'} (returned model "${parsed?.model ?? options.model}").`
                            : l1FailedSummary),
                    metrics: {
                        httpStatus: exchange?.status ?? null,
                        returnedModel: parsed?.model ?? 'none',
                        clientIdentity: detectedClientIdentity ?? 'claude-cli',
                        crossFamilyMismatch,
                        canaryIntact,
                    },
                },
                {
                    id: 'l1-claude-code-live',
                    layer: 'layer1',
                    dimension: 'protocol_native',
                    title: 'Claude Code CLI native SSE & encrypted thinking signature',
                    status: refusal || (basicAvailabilityOk && !hasSig)
                        ? 'skip'
                        : basicAvailabilityOk
                            ? 'pass'
                            : 'fail',
                    summary: refusalSummary ??
                        (!basicAvailabilityOk
                            ? l1FailedSummary
                            : hasSig
                                ? `Captured ${parsed?.signatureDeltaCount ?? 0} signature_delta chunk(s) (${parsed?.thinkingSignatureChars ?? 0} chars) and ${parsed?.redactedThinkingCount ?? 0} redacted_thinking block(s) via ${detectedClientIdentity ?? 'claude-cli'} (effort=${effortLabel}).`
                                : nonFlagship
                                    ? `Native Claude Code SSE stream succeeded on lightweight tier (${detectedClientIdentity ?? 'claude-cli'}).`
                                    : `Native Claude Code SSE stream succeeded (${detectedClientIdentity ?? 'claude-cli'}) without encrypted thinking signature blocks (recorded neutrally without affecting authenticity verdict).`),
                    metrics: {
                        httpStatus: exchange?.status ?? null,
                        returnedModel: parsed?.model ?? 'none',
                        clientIdentity: detectedClientIdentity ?? 'claude-cli',
                        usedEffort,
                        effortLevel: effortLabel,
                        signatureDeltas: parsed?.signatureDeltaCount ?? 0,
                        signatureChars: parsed?.thinkingSignatureChars ?? 0,
                        redactedBlocks: parsed?.redactedThinkingCount ?? 0,
                        canaryIntact,
                        sseEvents: parsed?.sseEventTypes.length ?? 0,
                        ttftMs: parsed?.jitter.ttftMs ?? null,
                    },
                },
            ];
            const authenticityStatus = deriveLayer1AuthenticityStatus(l1Checks);
            layer1 = {
                status: authenticityStatus,
                authenticityStatus,
                observation: {
                    nativePassThrough: !basicAvailabilityOk
                        ? 'unavailable'
                        : hasSig
                            ? 'native_signed'
                            : 'native_stream',
                    thinkingSignatureObserved: basicAvailabilityOk ? hasSig : null,
                    thinkingMode: usedEffort ? 'adaptive' : 'none',
                    promptCacheReadObserved: parsed?.usage.cacheReadInputTokens !== null &&
                        parsed?.usage.cacheReadInputTokens !== undefined
                        ? parsed.usage.cacheReadInputTokens > 0
                        : null,
                    trueStreamingObserved: parsed
                        ? parsed.jitter.streamed && !parsed.jitter.suspectedBuffered
                        : null,
                    ttftMs: parsed?.jitter.ttftMs ?? null,
                    summary: refusalSummary
                        ? 'Claude Code protocol observation unavailable because the upstream safety classifier refused the request.'
                        : !basicAvailabilityOk
                            ? 'Claude Code protocol observation unavailable because the request failed.'
                            : hasSig
                                ? `Native Claude Code pass-through with encrypted thinking signature (${parsed?.thinkingSignatureChars ?? 0} chars).`
                                : 'Native Claude Code streaming succeeded without encrypted thinking signatures.',
                },
                protocol: 'anthropic',
                returnedModel: parsed?.model ?? null,
                requestId: parsed?.requestId ?? null,
                checks: l1Checks,
                jitter: parsed?.jitter ?? null,
                differentialDelta: null,
            };
            options.onProgress?.({ layer: 'layer1', step: 'Layer 1 complete', completed: 1, total: 1 });
        }
        if (enableLayer2) {
            layer2 = {
                status: 'skip',
                mode: 'claude_code_builtin',
                checks: [
                    {
                        id: 'l2-claude-code-builtin-context',
                        layer: 'layer2',
                        title: 'Tokenizer & injection check (covered by Standard API track)',
                        status: 'skip',
                        summary: 'Claude Code CLI injects its official built-in system prompt and tool definitions; raw prompt tokenizer and zero-injection accounting is covered independently by the Standard API track.',
                    },
                ],
            };
        }
        if (!enableLayer3) {
            layer3 = buildClaudeCodeSkippedLayer3(options.manifest);
        }
        else if (options.detector) {
            const matched = matchModelInLibrary(options.model, options.manifest.models);
            if (matched === null) {
                layer3 = evaluateFingerprintSamples({
                    samples: [],
                    manifest: options.manifest,
                    detector: options.detector,
                    claimedModel: options.model,
                    manualMode: false,
                    imageMode: false,
                });
            }
            else {
                const maxRetries = Math.max(0, options.sampleRetries ?? DEFAULT_L3_SAMPLE_RETRIES);
                const retryDelayMs = options.sampleRetryDelayMs ?? DEFAULT_L3_SAMPLE_RETRY_DELAY_MS;
                const usedLengths = [];
                const collectCcRound = async (roundChallenges, roundNumber) => {
                    for (const challenge of roundChallenges) {
                        usedLengths.push(challenge.expectedCount);
                    }
                    const out = [];
                    for (let i = 0; i < roundChallenges.length; i += 1) {
                        const challenge = roundChallenges[i];
                        if (!challenge)
                            continue;
                        options.onProgress?.({
                            layer: 'layer3',
                            step: roundNumber > 1
                                ? `Claude Code round ${roundNumber} fingerprint challenge ${i + 1}/${roundChallenges.length}`
                                : `Claude Code fingerprint challenge ${i + 1}/${roundChallenges.length}`,
                            completed: i,
                            total: roundChallenges.length,
                        });
                        const runOnce = async (activeChallenge) => {
                            try {
                                const inv = await runSingleClaudeCliPrompt({
                                    claudeCliPath,
                                    model: options.model,
                                    prompt: activeChallenge.prompt,
                                    proxy,
                                    apiKey: options.apiKey,
                                    timeoutMs,
                                    signal: options.signal,
                                    spawnImpl,
                                });
                                detectedClientIdentity = inv.clientIdentity ?? detectedClientIdentity;
                                const replyText = inv.stdout.trim() || inv.exchange?.parsed?.text || '';
                                const errNote = inv.exitCode !== 0 && !replyText.trim()
                                    ? inv.exchange?.errorText || inv.stderr || `exit ${inv.exitCode}`
                                    : undefined;
                                return analyzeSampleReply(activeChallenge, replyText, false, errNote);
                            }
                            catch (error) {
                                if (error instanceof CircuitBreakError)
                                    throw error;
                                if (options.signal?.aborted)
                                    throw error;
                                const msg = redactSecret(error instanceof Error ? error.message : String(error), options.apiKey);
                                return analyzeSampleReply(activeChallenge, '', false, msg);
                            }
                        };
                        let activeChallenge = challenge;
                        const usedLanguages = [challenge.language];
                        let sample = await runOnce(activeChallenge);
                        for (let retry = 0; retry < maxRetries && !sample.accepted; retry += 1) {
                            await sleepWithSignal(retryDelayMs, options.signal);
                            activeChallenge = buildReplacementChallenge(activeChallenge, usedLengths, {
                                excludeLanguages: usedLanguages,
                                englishOnly: false,
                            });
                            usedLanguages.push(activeChallenge.language);
                            const retried = await runOnce(activeChallenge);
                            if (retried.accepted || retried.parsedNumbers > sample.parsedNumbers) {
                                sample = retried;
                            }
                        }
                        out.push(sample);
                    }
                    return out;
                };
                const round1Challenges = options.challenges ?? buildChallengeSet();
                const round1Samples = await collectCcRound(round1Challenges, 1);
                options.onProgress?.({
                    layer: 'layer3',
                    step: 'Scoring with Dubias 84-model detector + ModelTrace gate',
                    completed: round1Challenges.length,
                    total: round1Challenges.length,
                });
                const firstEval = evaluateFingerprintSamples({
                    samples: round1Samples,
                    manifest: options.manifest,
                    detector: options.detector,
                    claimedModel: options.model,
                    manualMode: false,
                    imageMode: false,
                });
                if (maxRounds >= 2 && shouldCollectSecondFingerprintRound(firstEval)) {
                    const round2Challenges = buildChallengeSet({
                        startIndex: round1Challenges.length,
                        excludeLengths: round1Challenges.map((c) => c.expectedCount),
                    });
                    const round2Samples = await collectCcRound(round2Challenges, 2);
                    const combined = [...round1Samples, ...round2Samples];
                    options.onProgress?.({
                        layer: 'layer3',
                        step: 'Scoring 6 combined samples with Dubias 84-model detector + ModelTrace gate',
                        completed: combined.length,
                        total: combined.length,
                    });
                    layer3 = evaluateFingerprintSamples({
                        samples: combined,
                        manifest: options.manifest,
                        detector: options.detector,
                        claimedModel: options.model,
                        manualMode: false,
                        imageMode: false,
                    });
                }
                else {
                    layer3 = firstEval;
                }
            }
        }
        if (enableLayer4) {
            const l4RetryDelayMs = Math.max(0, options.l4RetryDelayMs ?? DEFAULT_CC_L4_RETRY_DELAY_MS);
            const seedBase = options.sanitySeed ?? Math.floor(Math.random() * 1_000_000);
            const specs = [
                generateStateMachineTask(seedBase),
                generateBoundaryCodeTask(seedBase + 17),
                ...(includeNeedle16k ? [generateNeedle16kTask(seedBase + 31)] : []),
            ];
            const taskResults = [];
            const l4Checks = [];
            for (let i = 0; i < specs.length; i += 1) {
                const spec = specs[i];
                if (!spec)
                    continue;
                options.onProgress?.({
                    layer: 'layer4',
                    step: `Claude Code sanity task ${i + 1}/${specs.length}: ${spec.title}`,
                    completed: i,
                    total: specs.length,
                });
                const taskStart = performance.now();
                try {
                    const expectedKeys = Object.keys(spec.expectedAnswer);
                    const runTaskOnce = async () => {
                        const { invocation } = await runClaudeCliWithEffortFallback({
                            claudeCliPath,
                            model: options.model,
                            prompt: `${spec.prompt} Do not invoke tools.`,
                            effort: preferredEffort,
                            proxy,
                            apiKey: options.apiKey,
                            timeoutMs,
                            signal: options.signal,
                            spawnImpl,
                        });
                        detectedClientIdentity = invocation.clientIdentity ?? detectedClientIdentity;
                        const parsed = invocation.exchange?.parsed ?? null;
                        const extraTexts = [...invocation.exchanges].reverse().map((e) => e.parsed?.text ?? '');
                        const replyText = selectBestSanityReplyText(invocation.stdout, parsed?.text, extraTexts, expectedKeys);
                        const refusal = findUpstreamRefusal(invocation.exchanges);
                        const executionFailure = refusal
                            ? null
                            : inspectClaudeCodeL4Failure(invocation, replyText, expectedKeys);
                        return { invocation, parsed, replyText, refusal, executionFailure };
                    };
                    let outcome = await runTaskOnce();
                    if (outcome.executionFailure?.retryable && !options.signal?.aborted) {
                        options.onProgress?.({
                            layer: 'layer4',
                            step: `Claude Code sanity task ${i + 1}/${specs.length}: retrying once after transient execution failure`,
                            completed: i,
                            total: specs.length,
                        });
                        await sleepWithSignal(l4RetryDelayMs, options.signal);
                        outcome = await runTaskOnce();
                    }
                    const latencyMs = Math.round(performance.now() - taskStart);
                    if (outcome.refusal) {
                        const refused = buildRefusedSanityResult(spec, outcome.refusal, latencyMs);
                        taskResults.push(refused);
                        l4Checks.push(toClaudeCodeL4Check(spec, refused));
                        continue;
                    }
                    if (outcome.executionFailure) {
                        const safeSummary = redactSecret(outcome.executionFailure.summary, options.apiKey).slice(0, 220);
                        const safeExcerpt = redactSecret(outcome.replyText ||
                            outcome.invocation.stderr ||
                            outcome.invocation.exchange?.errorText ||
                            '', options.apiKey)
                            .trim()
                            .slice(0, 220);
                        const failed = {
                            id: spec.id,
                            kind: spec.kind,
                            title: spec.title,
                            status: 'fail',
                            expected: spec.expectedAnswer,
                            actual: null,
                            rawExcerpt: safeExcerpt,
                            reasoningObserved: false,
                            latencyMs,
                            summary: safeSummary,
                        };
                        taskResults.push(failed);
                        l4Checks.push(toClaudeCodeL4Check(spec, failed));
                        continue;
                    }
                    const parsed = outcome.parsed;
                    const reasoningObserved = Boolean(parsed &&
                        (parsed.thinkingSignatureChars > 0 ||
                            parsed.signatureDeltaCount > 0 ||
                            parsed.redactedThinkingCount > 0 ||
                            parsed.reasoningText.trim().length > 0));
                    const graded = gradeSanityTask(spec, outcome.replyText, reasoningObserved, latencyMs);
                    taskResults.push(graded);
                    l4Checks.push(toClaudeCodeL4Check(spec, graded));
                }
                catch (error) {
                    if (error instanceof CircuitBreakError)
                        throw error;
                    if (options.signal?.aborted)
                        throw error;
                    const msg = redactSecret(error instanceof Error ? error.message : String(error), options.apiKey);
                    const failed = {
                        id: spec.id,
                        kind: spec.kind,
                        title: spec.title,
                        status: 'fail',
                        expected: spec.expectedAnswer,
                        actual: null,
                        rawExcerpt: '',
                        reasoningObserved: false,
                        latencyMs: Math.round(performance.now() - taskStart),
                        summary: `Execution error: ${msg.slice(0, 180)}`,
                    };
                    taskResults.push(failed);
                    l4Checks.push({
                        id: `l4-cc-${spec.kind}`,
                        layer: 'layer4',
                        title: spec.title,
                        status: 'fail',
                        summary: failed.summary,
                    });
                }
            }
            layer4 = {
                status: summarizeSanityStatus(taskResults),
                flagshipAutoDetected: flagship,
                tierLabel: flagship ? 'flagship' : 'standard',
                tasks: taskResults,
                checks: l4Checks,
            };
            options.onProgress?.({
                layer: 'layer4',
                step: 'Layer 4 complete',
                completed: specs.length,
                total: specs.length,
            });
        }
    }
    catch (error) {
        if (error instanceof CircuitBreakError) {
            circuitBreak = error.info;
        }
        else {
            throw error;
        }
    }
    finally {
        await proxy.close();
    }
    const baseline = extractBaselineMeta(options.manifest);
    const layer1Authenticity = layer1
        ? (layer1.authenticityStatus ?? deriveLayer1AuthenticityStatus(layer1.checks))
        : undefined;
    const overallStatus = aggregateStatuses([layer1Authenticity, layer2?.status, layer3?.status, layer4?.status], circuitBreak);
    const protocolObservation = deriveProtocolObservation(layer1);
    return {
        schema: 'xiuai-api-verify-report-v1',
        createdAt: new Date().toISOString(),
        durationMs: Math.round(performance.now() - startedAt),
        clientTrack: 'claude-code',
        clientIdentity: detectedClientIdentity,
        target: {
            baseUrl: options.baseUrl,
            protocol: 'anthropic',
            model: options.model,
            transportMode: 'direct',
        },
        overallStatus,
        authenticityStatus: overallStatus,
        protocolObservation,
        circuitBreak,
        layer1,
        layer2,
        layer3,
        layer4,
        baseline,
    };
}
