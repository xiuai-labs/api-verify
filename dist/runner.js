import { deriveLayer1AuthenticityStatus, deriveProtocolObservation, runLayer1Protocol, } from "./layer1-protocol.js";
import { runLayer2Tokenizer } from "./layer2-tokenizer.js";
import { extractBaselineMeta, runLayer3Fingerprint } from "./layer3-fingerprint.js";
import { runLayer4Sanity } from "./layer4-sanity.js";
import { createAutoTransport, isFlagshipModel } from "./protocols.js";
import { CircuitBreakError } from "./sse.js";
export function defaultLayersForTarget(_protocol, model) {
    return {
        layer1: true,
        layer2: true,
        layer2TokenizerEc2: false,
        layer3: true,
        layer3ImageMode: false,
        layer4: isFlagshipModel(model),
        layer4Needle16k: false,
    };
}
function aggregateStatus(statuses, circuitBreak) {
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
export async function runVerificationSuite(options) {
    const startedAt = performance.now();
    const defaults = defaultLayersForTarget(options.target.protocol, options.target.model);
    const layers = { ...defaults, ...options.layers };
    const transport = options.transport ??
        createAutoTransport(options.target.proxyUrl, options.target.transportMode ?? 'auto');
    let layer1 = null;
    let layer2 = null;
    let layer3 = null;
    let layer4 = null;
    let circuitBreak = null;
    try {
        if (layers.layer1) {
            layer1 = await runLayer1Protocol(options.target, transport, {
                signal: options.signal,
                onStep: (step, completed, total) => options.onProgress?.({ layer: 'layer1', step, completed, total }),
            });
        }
        if (layers.layer2) {
            layer2 = await runLayer2Tokenizer(options.target, transport, {
                bank: options.tokenizerBank,
                enableEc2: layers.layer2TokenizerEc2,
                layer1Result: layer1,
                claudeThrottleMs: options.claudeThrottleMs,
                signal: options.signal,
                onStep: (step, completed, total) => options.onProgress?.({ layer: 'layer2', step, completed, total }),
            });
        }
        if (layers.layer3 && options.detector) {
            layer3 = await runLayer3Fingerprint(options.target, transport, {
                manifest: options.manifest,
                detector: options.detector,
                imageMode: layers.layer3ImageMode,
                imageRenderer: options.imageRenderer,
                signal: options.signal,
                onStep: (step, completed, total) => options.onProgress?.({ layer: 'layer3', step, completed, total }),
            });
        }
        if (layers.layer4) {
            layer4 = await runLayer4Sanity(options.target, transport, {
                includeNeedle16k: layers.layer4Needle16k,
                seed: options.sanitySeed,
                signal: options.signal,
                onStep: (step, completed, total) => options.onProgress?.({ layer: 'layer4', step, completed, total }),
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
    const baseline = extractBaselineMeta(options.manifest);
    const layer1Authenticity = layer1
        ? (layer1.authenticityStatus ?? deriveLayer1AuthenticityStatus(layer1.checks))
        : undefined;
    const overallStatus = aggregateStatus([layer1Authenticity, layer2?.status, layer3?.status, layer4?.status], circuitBreak);
    const protocolObservation = deriveProtocolObservation(layer1);
    return {
        schema: 'xiuai-api-verify-report-v1',
        createdAt: new Date().toISOString(),
        durationMs: Math.round(performance.now() - startedAt),
        clientTrack: 'standard-api',
        clientIdentity: null,
        target: {
            baseUrl: options.target.baseUrl,
            protocol: options.target.protocol,
            model: options.target.model,
            transportMode: options.target.transportMode ?? 'auto',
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
