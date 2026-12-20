import type { VerifyReport } from './types.js';
export type SanitizedReportExport = {
    readonly report: VerifyReport;
    readonly sha256: string;
};
export declare function sanitizeReportForExport(report: VerifyReport, apiKeyToScrub?: string): Promise<SanitizedReportExport>;
export type SanitizedBatchExport = {
    readonly schema: 'xiuai-api-verify-batch-v1';
    readonly exportedAt: string;
    readonly endpoint: string;
    readonly scope: string;
    readonly total: number;
    readonly passed: number;
    readonly review: number;
    readonly anomaly: number;
    readonly reports: readonly VerifyReport[];
    readonly sha256: string;
};
export declare function sanitizeBatchReportsForExport(reports: readonly VerifyReport[], meta: {
    readonly endpoint: string;
    readonly scope: string;
}, apiKeyToScrub?: string): Promise<SanitizedBatchExport>;
export declare function renderReportCardPngDataUrl(report: VerifyReport, apiKeyToScrub?: string): Promise<string | null>;
