export type ImagePromptPayload = {
    readonly pngBase64: string;
    readonly instructionText: string;
    readonly width: number;
    readonly height: number;
};
export type PromptImageRenderer = (prompt: string) => Promise<ImagePromptPayload>;
export declare function pickGenericImageInstruction(): string;
export declare function renderPromptToBitmapPng(prompt: string): Promise<ImagePromptPayload>;
export declare function renderPromptToCanvasPng(prompt: string): Promise<ImagePromptPayload>;
