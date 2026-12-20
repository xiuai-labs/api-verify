export declare const POSITIONAL_WEIGHTS: readonly [0.6, 0.15, 0.125, 0.125];
export type PositionalHead = {
    readonly params: readonly {
        readonly mean: readonly number[];
        readonly scale: readonly number[];
    }[];
    readonly weights: readonly (readonly number[])[];
    readonly bias: readonly number[];
};
export declare function positionalFeatures(numbers: readonly number[]): number[][];
export declare function positionalDecision(numbers: readonly number[], head: PositionalHead): number[];
