import type { PositionalHead } from './positional.js';
export type Vector = readonly number[];
export type Matrix = readonly Vector[];
export type Preprocessing = readonly {
    readonly mean: Vector;
    readonly scale: Vector;
}[];
export type FeatureBank = {
    readonly feature_mean: Vector;
    readonly feature_scale: Vector;
    readonly nuisance_basis: Matrix;
    readonly centroids: Matrix;
};
export type SharedDetector = {
    readonly schema: 'shared-detector-v2';
    readonly source_run: string;
    readonly base_sha256: string;
    readonly source_reference_sha256: string;
    readonly bank_built_at: string;
    readonly model_ids: readonly string[];
    readonly response_counts: readonly number[];
    readonly rerank?: Matrix;
    readonly rerank_version?: 1 | 2;
    readonly calibration_sha256?: string | null;
    readonly calibration?: null | {
        readonly schema: 'shared-confidence-v2';
        readonly method: 'ranking-temperature';
        readonly tau: number;
        readonly rerank_tau?: number;
        readonly transition_tau?: number;
        readonly binding: {
            readonly base_sha256: string;
            readonly reference_sha256: string;
            readonly model_ids: readonly string[];
        };
        readonly calibration_run: string;
    };
    readonly ranker: {
        readonly head_params: Preprocessing;
        readonly full_params: Preprocessing;
        readonly lda_weights: Matrix;
        readonly lda_bias: Vector;
        readonly references: readonly Matrix[];
        readonly bank: {
            readonly hellinger: FeatureBank;
            readonly ordered_blocks: FeatureBank & {
                readonly environment_centroids: readonly Matrix[];
            };
        };
        readonly blend: {
            readonly frequency: number;
            readonly positional: number;
        };
        readonly positional: PositionalHead;
    };
};
export type DubiasBankModelMeta = {
    readonly id: string;
    readonly display_name: string;
    readonly family: string;
    readonly family_name: string;
    readonly response_count: number;
};
export type DubiasManifest = {
    readonly schema: 'xiuai-dubias-manifest-v1';
    readonly upstream: {
        readonly name: string;
        readonly repository: string;
        readonly license: string;
        readonly reference_site: string;
    };
    readonly detector: {
        readonly schema: string;
        readonly source_run: string;
        readonly bank_built_at: string;
        readonly base_sha256: string;
        readonly source_reference_sha256: string;
        readonly detector_sha256: string;
        readonly raw_bytes: number;
        readonly gzip_bytes: number;
        readonly rerank_version: number;
        readonly calibration_schema: string | null;
        readonly calibration_run: string | null;
        readonly model_count: number;
    };
    readonly tokenizer: {
        readonly schema: string;
        readonly generated_at: string;
        readonly classes: number;
        readonly probes: number;
        readonly bank_sha256: string;
        readonly archive_manifest_sha256: string | null;
    };
    readonly models: readonly DubiasBankModelMeta[];
};
export declare function decodeDetector(data: Uint8Array): SharedDetector;
export declare function gunzipBytes(compressed: Uint8Array): Promise<Uint8Array>;
export declare function sha256Hex(bytes: Uint8Array): Promise<string>;
export declare function decodeCompressedDetector(compressed: Uint8Array, expectedSha256?: string): Promise<{
    readonly detector: SharedDetector;
    readonly sha256: string;
}>;
