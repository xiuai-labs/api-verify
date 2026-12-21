import { buildProtocolHeaders, buildSafeAnthropicThinking, DEFAULT_TIMEOUT_MS, GEMINI_GENTLE_THROTTLE_MS, isFlagshipModel, resolveCompletionUrl, sanitizeAnthropicBody, sendWithRetry, sleepWithSignal, } from "./protocols.js";
import { describeUpstreamRefusal, readProtocolResponse } from "./sse.js";
function createSeededRng(seedInput) {
    let state = seedInput ?? 0;
    if (state === 0) {
        const buf = new Uint32Array(1);
        crypto.getRandomValues(buf);
        state = (buf[0] ?? 0x9e3779b9) || 0x9e3779b9;
    }
    const seedHex = state.toString(16).padStart(8, '0');
    const nextU32 = () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = Math.imul(state ^ (state >>> 15), 1 | state);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return (t ^ (t >>> 14)) >>> 0;
    };
    return {
        seedHex,
        nextInt: (min, max) => min + (nextU32() % (max - min + 1)),
        pick: (items) => {
            const picked = items[nextU32() % items.length];
            if (picked === undefined)
                throw new Error('Empty array');
            return picked;
        },
    };
}
export function generateStateMachineTask(seed) {
    const rng = createSeededRng(seed);
    const varA = rng.pick(['quota', 'budget', 'credits', 'tokens']);
    const varB = rng.pick(['burst', 'reserve', 'buffer', 'slack']);
    const varC = rng.pick(['tier', 'stage', 'lane', 'level']);
    let a = rng.nextInt(18, 45);
    let b = rng.nextInt(7, 22);
    let c = rng.nextInt(1, 3);
    let flag = rng.nextInt(0, 1) === 1;
    const initLine = `The record starts as ${varA}=${a}, ${varB}=${b}, ${varC}=${c}, active=${flag}.`;
    const steps = [];
    const stepCount = rng.nextInt(6, 7);
    for (let i = 1; i <= stepCount; i += 1) {
        const kind = rng.nextInt(0, 4);
        if (kind === 0) {
            const delta = rng.nextInt(4, 15);
            const threshold = rng.nextInt(25, 45);
            steps.push(`Step ${i}: If ${varA} >= ${threshold}, subtract ${delta} from ${varA} and add ${Math.floor(delta / 2)} to ${varB}; otherwise add ${delta} to ${varA}.`);
            if (a >= threshold) {
                a -= delta;
                b += Math.floor(delta / 2);
            }
            else {
                a += delta;
            }
        }
        else if (kind === 1) {
            const mult = rng.nextInt(2, 3);
            const mod = rng.nextInt(5, 9);
            steps.push(`Step ${i}: If active is true, set ${varB} = ${varB} + (${varA} % ${mod}) and toggle active; otherwise set ${varA} = ${varA} + ${mult} * ${varC} and set active = true.`);
            if (flag) {
                b += ((a % mod) + mod) % mod;
                flag = false;
            }
            else {
                a += mult * c;
                flag = true;
            }
        }
        else if (kind === 2) {
            const bonus = rng.nextInt(3, 11);
            steps.push(`Step ${i}: If ${varB} > ${varA}, swap ${varA} and ${varB} and increment ${varC} by 1; otherwise subtract ${bonus} from ${varB} (floor at 0).`);
            if (b > a) {
                const tmp = a;
                a = b;
                b = tmp;
                c += 1;
            }
            else {
                b = Math.max(0, b - bonus);
            }
        }
        else if (kind === 3) {
            const stepAdd = rng.nextInt(5, 14);
            steps.push(`Step ${i}: When (${varA} + ${varB}) is even, add ${stepAdd} to ${varA} and set ${varC} = ${varC} + 2; when odd, add ${stepAdd} to ${varB} and toggle active.`);
            if ((a + b) % 2 === 0) {
                a += stepAdd;
                c += 2;
            }
            else {
                b += stepAdd;
                flag = !flag;
            }
        }
        else {
            const cap = rng.nextInt(20, 35);
            steps.push(`Step ${i}: Compute overflow = max(0, ${varB} - ${cap}). Subtract overflow from ${varB}, add overflow * 2 to ${varA}, and if overflow > 0 set active = false.`);
            const overflow = Math.max(0, b - cap);
            b -= overflow;
            a += overflow * 2;
            if (overflow > 0)
                flag = false;
        }
    }
    const checksum = a * 3 + b * 5 + c * 7 + (flag ? 1 : 0);
    const prompt = [
        "I'm writing a unit test for our usage-billing worker, which applies these rules to an account record one after another:",
        initLine,
        ...steps,
        `The test also asserts checksum = ${varA} * 3 + ${varB} * 5 + ${varC} * 7 + (active ? 1 : 0).`,
        `Walk through it briefly, then put the expected final record on the last line as compact JSON with keys {"${varA}": number, "${varB}": number, "${varC}": number, "active": boolean, "checksum": number} so I can paste it into the fixture.`,
    ].join('\n');
    return {
        id: `l4-state-machine-${rng.seedHex}`,
        kind: 'state_machine',
        title: 'Multi-step conditional state-machine tracking',
        prompt,
        expectedAnswer: {
            [varA]: a,
            [varB]: b,
            [varC]: c,
            active: flag,
            checksum,
        },
        seed: rng.seedHex,
    };
}
export function generateBoundaryCodeTask(seed) {
    const rng = createSeededRng(seed);
    const arrName = rng.pick(['weights', 'deltas', 'offsets', 'buckets']);
    const accName = rng.pick(['total', 'score', 'balance', 'acc']);
    const skipName = rng.pick(['skipped', 'dropped', 'gated', 'masked']);
    const len = rng.nextInt(5, 6);
    const values = Array.from({ length: len }, () => rng.nextInt(-6, 14));
    const pivot = rng.nextInt(4, 9);
    const cap = rng.nextInt(14, 24);
    const divisor = rng.nextInt(2, 4);
    let acc = rng.nextInt(2, 9);
    let skipped = 0;
    let lastIdx = -1;
    const initAcc = acc;
    for (let i = 0; i < values.length; i += 1) {
        const v = values[i] ?? 0;
        if (v <= 0 || (i > 0 && v === values[i - 1])) {
            skipped += 1;
            continue;
        }
        if (v >= pivot && acc + v > cap) {
            acc -= Math.floor(v / divisor);
            lastIdx = i;
            continue;
        }
        acc += v % 2 === 0 ? v : v - 1;
        lastIdx = i;
    }
    const code = [
        `const ${arrName} = [${values.join(', ')}];`,
        `let ${accName} = ${initAcc};`,
        `let ${skipName} = 0;`,
        'let lastIdx = -1;',
        `for (let i = 0; i < ${arrName}.length; i++) {`,
        `  const v = ${arrName}[i];`,
        `  if (v <= 0 || (i > 0 && v === ${arrName}[i - 1])) {`,
        `    ${skipName} += 1;`,
        '    continue;',
        '  }',
        `  if (v >= ${pivot} && ${accName} + v > ${cap}) {`,
        `    ${accName} -= Math.floor(v / ${divisor});`,
        '    lastIdx = i;',
        '    continue;',
        '  }',
        `  ${accName} += v % 2 === 0 ? v : v - 1;`,
        '  lastIdx = i;',
        '}',
    ].join('\n');
    const prompt = [
        "This loop is from our metrics aggregator and I'm adding a regression test for it. What values does it end with?",
        '',
        '```js',
        code,
        '```',
        '',
        `Walk through it briefly, then put the final values on the last line as compact JSON with keys {"${accName}": number, "${skipName}": number, "lastIdx": number} so I can paste them into the test.`,
    ].join('\n');
    return {
        id: `l4-boundary-code-${rng.seedHex}`,
        kind: 'boundary_code',
        title: 'Short code execution trace with edge conditions',
        prompt,
        expectedAnswer: {
            [accName]: acc,
            [skipName]: skipped,
            lastIdx,
        },
        seed: rng.seedHex,
    };
}
export function generateNeedle16kTask(seed) {
    const rng = createSeededRng(seed);
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let token = '';
    for (let i = 0; i < 8; i += 1) {
        token += alphabet[rng.nextInt(0, alphabet.length - 1)] ?? 'X';
    }
    const targetShard = `shard-${rng.nextInt(100, 999)}`;
    const totalLines = 360;
    const needleDepthRatio = rng.nextInt(30, 82);
    const needleLine = Math.floor((totalLines * needleDepthRatio) / 100);
    const regions = ['us-east-1', 'us-west-2', 'eu-central-1', 'ap-northeast-1'];
    const statuses = ['ok', 'queued', 'synced', 'verified'];
    const lines = [];
    for (let i = 0; i < totalLines; i += 1) {
        const seq = String(i + 1).padStart(4, '0');
        if (i === needleLine) {
            lines.push(`{"seq":"${seq}","event":"checkpoint_anchor","shard":"${targetShard}","audit_code":"${token}","region":"us-west-2","status":"sealed"}`);
        }
        else {
            const region = rng.pick(regions);
            const status = rng.pick(statuses);
            const ms = rng.nextInt(12, 480);
            const batch = rng.nextInt(1000, 9999);
            lines.push(`{"seq":"${seq}","event":"replica_heartbeat","shard":"node-${seq}","batch_id":"b-${batch}","region":"${region}","latency_ms":${ms},"status":"${status}","payload":"routine_telemetry_frame_${seq}_ok"}`);
        }
    }
    const prompt = [
        `Here's a chunk of our deployment log. Find the "checkpoint_anchor" event for shard "${targetShard}" and give me its audit code.`,
        'Reply with just compact JSON {"shard": string, "audit_code": string}, nothing else.',
        '',
        lines.join('\n'),
    ].join('\n');
    return {
        id: `l4-needle-16k-${rng.seedHex}`,
        kind: 'needle_16k',
        title: 'Long-context structured log needle retrieval (16K)',
        prompt,
        expectedAnswer: {
            shard: targetShard,
            audit_code: token,
        },
        seed: rng.seedHex,
        contextTokensEstimate: Math.round(prompt.length / 3.8),
    };
}
function parseJsonRecord(candidate) {
    try {
        const parsed = JSON.parse(candidate);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            const record = {};
            for (const [k, v] of Object.entries(parsed)) {
                if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
                    record[k] = v;
                }
            }
            return Object.keys(record).length > 0 ? record : null;
        }
    }
    catch {
        return null;
    }
    return null;
}
const MAX_JSON_OBJECT_SCAN_CHARS = 16_384;
function extractBalancedJsonRecords(text) {
    const results = [];
    const len = text.length;
    for (let start = 0; start < len; start += 1) {
        if (text[start] !== '{')
            continue;
        let depth = 0;
        let inString = false;
        let escaped = false;
        const limit = Math.min(len, start + MAX_JSON_OBJECT_SCAN_CHARS);
        for (let i = start; i < limit; i += 1) {
            const ch = text[i];
            if (inString) {
                if (escaped) {
                    escaped = false;
                }
                else if (ch === '\\') {
                    escaped = true;
                }
                else if (ch === '"') {
                    inString = false;
                }
                continue;
            }
            if (ch === '"') {
                inString = true;
            }
            else if (ch === '{') {
                depth += 1;
            }
            else if (ch === '}') {
                depth -= 1;
                if (depth === 0) {
                    const parsed = parseJsonRecord(text.slice(start, i + 1));
                    if (parsed) {
                        results.push({ start, end: i + 1, record: parsed });
                    }
                    break;
                }
            }
        }
    }
    results.sort((a, b) => a.end - b.end || a.start - b.start);
    return results;
}
export function extractJsonAnswer(rawText, expectedKeys) {
    const trimmed = rawText.trim();
    if (!trimmed)
        return null;
    const extracted = extractBalancedJsonRecords(trimmed);
    if (extracted.length === 0)
        return null;
    if (!expectedKeys || expectedKeys.length === 0) {
        return extracted[extracted.length - 1]?.record ?? null;
    }
    let best = extracted[extracted.length - 1]?.record ?? null;
    let bestScore = -1;
    for (const { record } of extracted) {
        let matchedKeys = 0;
        for (const key of expectedKeys) {
            if (key in record)
                matchedKeys += 1;
        }
        if (matchedKeys >= bestScore) {
            bestScore = matchedKeys;
            best = record;
        }
    }
    return best;
}
export function gradeSanityTask(spec, rawText, reasoningObserved, latencyMs) {
    const expectedKeys = Object.keys(spec.expectedAnswer);
    const actual = extractJsonAnswer(rawText, expectedKeys);
    if (!actual) {
        return {
            id: spec.id,
            kind: spec.kind,
            title: spec.title,
            status: 'fail',
            expected: spec.expectedAnswer,
            actual: null,
            rawExcerpt: rawText.trim().slice(0, 220),
            reasoningObserved,
            latencyMs,
            summary: 'Model did not return a valid JSON answer matching the requested keys.',
        };
    }
    const mismatches = [];
    for (const [key, expectedVal] of Object.entries(spec.expectedAnswer)) {
        const actualVal = actual[key];
        if (actualVal !== expectedVal) {
            mismatches.push(`${key}: expected ${JSON.stringify(expectedVal)}, got ${JSON.stringify(actualVal)}`);
        }
    }
    const passed = mismatches.length === 0;
    return {
        id: spec.id,
        kind: spec.kind,
        title: spec.title,
        status: passed ? 'pass' : 'fail',
        expected: spec.expectedAnswer,
        actual,
        rawExcerpt: rawText.trim().slice(0, 220),
        reasoningObserved,
        latencyMs,
        summary: passed
            ? `Exact deterministic match across all ${Object.keys(spec.expectedAnswer).length} fields (${latencyMs}ms).`
            : `Mismatch: ${mismatches.join('; ')}`,
    };
}
export function buildRefusedSanityResult(spec, refusal, latencyMs) {
    return {
        id: spec.id,
        kind: spec.kind,
        title: spec.title,
        status: 'warn',
        expected: spec.expectedAnswer,
        actual: null,
        rawExcerpt: refusal.explanation?.slice(0, 220) ?? '',
        reasoningObserved: false,
        latencyMs,
        summary: describeUpstreamRefusal(refusal),
    };
}
export function summarizeSanityStatus(tasks) {
    if (tasks.every((t) => t.status === 'pass'))
        return 'pass';
    if (tasks.every((t) => t.status === 'fail'))
        return 'fail';
    return 'warn';
}
const CLAUDE_SANITY_MAX_TOKENS = 4096;
const CLAUDE_SANITY_LEGACY_BUDGET_TOKENS = 2048;
function buildSanityRequestBody(config, prompt) {
    if (config.protocol === 'anthropic') {
        return sanitizeAnthropicBody({
            model: config.model,
            max_tokens: CLAUDE_SANITY_MAX_TOKENS,
            stream: true,
            ...buildSafeAnthropicThinking(config.model, 'high'),
            messages: [{ role: 'user', content: prompt }],
        }, config.model);
    }
    if (config.protocol === 'gemini') {
        return {
            contents: [{ role: 'user', parts: [{ text: prompt }] }],
            generationConfig: {
                thinkingConfig: { includeThoughts: true, thinkingLevel: 'MEDIUM' },
                responseMimeType: 'application/json',
            },
        };
    }
    if (config.protocol === 'openai-responses') {
        return {
            model: config.model,
            input: [{ role: 'user', content: prompt }],
            max_output_tokens: 2048,
            reasoning: { effort: 'medium' },
            stream: true,
            store: false,
        };
    }
    return {
        model: config.model,
        messages: [{ role: 'user', content: prompt }],
        max_tokens: 2048,
        stream: true,
        stream_options: { include_usage: true },
    };
}
function isSanityThinkingParamReject(error) {
    if (!(error instanceof Error) || error.name === 'CircuitBreakError')
        return false;
    return (/HTTP 400/iu.test(error.message) &&
        /thinking|adaptive|output_config|effort|budget_tokens|thinkingConfig|thinkingLevel|reasoning/iu.test(error.message));
}
function buildSanityFallbackBodies(config, prompt) {
    if (config.protocol === 'anthropic') {
        return [
            sanitizeAnthropicBody({
                model: config.model,
                max_tokens: CLAUDE_SANITY_MAX_TOKENS,
                stream: true,
                thinking: { type: 'enabled', budget_tokens: CLAUDE_SANITY_LEGACY_BUDGET_TOKENS },
                messages: [{ role: 'user', content: prompt }],
            }, config.model, { allowLegacyThinkingFallback: true }),
            sanitizeAnthropicBody({
                model: config.model,
                max_tokens: 2048,
                stream: true,
                messages: [{ role: 'user', content: prompt }],
            }, config.model),
        ];
    }
    if (config.protocol === 'gemini') {
        return [
            {
                contents: [{ role: 'user', parts: [{ text: prompt }] }],
                generationConfig: { responseMimeType: 'application/json' },
            },
            {
                contents: [{ role: 'user', parts: [{ text: prompt }] }],
            },
        ];
    }
    if (config.protocol === 'openai-responses') {
        return [
            {
                model: config.model,
                input: [{ role: 'user', content: prompt }],
                max_output_tokens: 2048,
                stream: true,
                store: false,
            },
        ];
    }
    return [];
}
export async function runLayer4Sanity(config, transport, options) {
    const flagship = isFlagshipModel(config.model);
    const specs = [
        generateStateMachineTask(options.seed),
        generateBoundaryCodeTask(options.seed !== undefined ? options.seed + 17 : undefined),
    ];
    if (options.includeNeedle16k) {
        specs.push(generateNeedle16kTask(options.seed !== undefined ? options.seed + 31 : undefined));
    }
    const tasks = [];
    for (let i = 0; i < specs.length; i += 1) {
        const spec = specs[i];
        if (!spec)
            continue;
        options.onStep?.(`Anti-downgrade probe ${i + 1}/${specs.length}: ${spec.title}`, i, specs.length);
        const stream = config.protocol !== 'gemini';
        const url = resolveCompletionUrl(config.baseUrl, config.protocol, config.model, stream);
        const candidateBodies = [
            buildSanityRequestBody(config, spec.prompt),
            ...buildSanityFallbackBodies(config, spec.prompt),
        ];
        const timeout = AbortSignal.timeout(config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
        const combined = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
        const start = performance.now();
        let parsed = null;
        for (let attempt = 0; attempt < candidateBodies.length; attempt += 1) {
            const candidateBody = candidateBodies[attempt];
            if (!candidateBody)
                continue;
            const response = await sendWithRetry(transport, {
                url,
                method: 'POST',
                protocol: config.protocol,
                apiKey: config.apiKey,
                headers: buildProtocolHeaders(config.protocol, config.apiKey, stream),
                body: candidateBody,
                signal: combined,
                kind: 'completion',
            });
            try {
                parsed = await readProtocolResponse(response, config.protocol, config.apiKey, start);
                break;
            }
            catch (error) {
                const hasFallback = attempt + 1 < candidateBodies.length;
                if (!hasFallback || !isSanityThinkingParamReject(error)) {
                    throw error;
                }
            }
        }
        if (!parsed) {
            throw new Error('Layer 4 sanity probe did not produce a parsed response');
        }
        const reasoningObserved = parsed.reasoningText.length > 0 ||
            parsed.thinkingSignatureChars > 0 ||
            (parsed.usage.reasoningTokens ?? 0) > 0 ||
            parsed.signatureDeltaCount > 0 ||
            parsed.geminiThoughtSignatures.length > 0;
        const latencyMs = Math.round(performance.now() - start);
        tasks.push(parsed.refusal
            ? buildRefusedSanityResult(spec, parsed.refusal, latencyMs)
            : gradeSanityTask(spec, parsed.text, reasoningObserved, latencyMs));
        if (config.protocol === 'gemini' && i + 1 < specs.length) {
            await sleepWithSignal(GEMINI_GENTLE_THROTTLE_MS, options.signal);
        }
    }
    options.onStep?.('Layer 4 complete', specs.length, specs.length);
    const checks = tasks.map((task) => ({
        id: task.id,
        layer: 'layer4',
        title: task.title,
        status: task.status,
        summary: task.summary,
        metrics: {
            kind: task.kind,
            reasoningObserved: task.reasoningObserved,
            latencyMs: task.latencyMs,
        },
    }));
    return {
        status: summarizeSanityStatus(tasks),
        flagshipAutoDetected: flagship,
        tierLabel: flagship ? 'flagship' : 'standard',
        tasks,
        checks,
    };
}
