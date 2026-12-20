import type { Layer1Result, Layer2Result, TokenizerClassScore, TokenizerObservation, TokenizerVerdictSummary, VerifyTargetConfig, VerifyTransport } from './types.ts';
export type TokenizerProbeDef = {
    readonly id: string;
    readonly category: string;
    readonly text: string;
};
export type TokenizerClassDef = {
    readonly id: string;
    readonly lab: string;
    readonly lab_name: string;
    readonly series: string;
    readonly series_zh: string;
    readonly members: readonly string[];
    readonly aliases: readonly string[];
    readonly counts: readonly number[];
    readonly alternatives?: Readonly<Record<string, readonly number[]>>;
};
export type TokenizerApiModelDef = {
    readonly pattern: string;
    readonly vendor: string;
    readonly class: string | null;
};
export type TokenizerBank = {
    readonly schema: 'tokenizer-bank-v1';
    readonly generated_at: string;
    readonly source: {
        readonly tool: string;
        readonly archive_manifest_sha256: string;
        readonly tokenizers: number;
        readonly candidates: number;
    };
    readonly wrapper: {
        readonly prefix: string;
        readonly suffix: string;
    };
    readonly probes: readonly TokenizerProbeDef[];
    readonly classes: readonly TokenizerClassDef[];
    readonly api_models: readonly TokenizerApiModelDef[];
};
export declare const CLAUDE_MIN_MAX_TOKENS = 16;
export declare const CLAUDE_SERIAL_THROTTLE_MS = 350;
export type TokenizerPosterior = {
    readonly classes: readonly TokenizerClassScore[];
    readonly unknown: number;
    readonly alien: number;
    readonly answered: number;
};
export declare function computeTokenizerPosterior(bank: TokenizerBank, observations: readonly TokenizerObservation[]): TokenizerPosterior | null;
export declare function selectNextEc2Probes(bank: TokenizerBank, posterior: TokenizerPosterior | null, asked: ReadonlySet<string>, count: number): string[];
export declare function buildTokenizerVerdict(bank: TokenizerBank, posterior: TokenizerPosterior, claimedModel: string): TokenizerVerdictSummary;
export declare function buildTokenizerProbeRequestBody(config: Pick<VerifyTargetConfig, 'protocol' | 'model'>, bank: TokenizerBank, probeText: string): Record<string, unknown>;
export declare function runLayer2Tokenizer(config: VerifyTargetConfig, transport: VerifyTransport, options: {
    readonly bank?: TokenizerBank;
    readonly enableEc2: boolean;
    readonly layer1Result?: Layer1Result | null;
    readonly maximumProbes?: number;
    readonly claudeThrottleMs?: number;
    readonly signal?: AbortSignal;
    readonly onStep?: (step: string, completed: number, total: number) => void;
}): Promise<Layer2Result>;
