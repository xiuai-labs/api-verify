export type AttestationKvBinding = {
  readonly get: (key: string, type?: 'text') => Promise<string | null>
  readonly put: (key: string, value: string) => Promise<void>
}

export type ProxyOptions = {
  readonly allowedOrigins?: readonly string[]
  readonly maxRequestsPerMinute?: number
  readonly rateLimiter?: {
    readonly limit: (input: { readonly key: string }) => Promise<{ readonly success: boolean }>
  }
  readonly attestationKv?: AttestationKvBinding
  readonly attestationWriteToken?: string
  readonly fetchImpl?: typeof fetch
}

export declare const SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS: number
export declare const SNAPSHOT_SHRINK_MIN_RATIO: number
export declare const SNAPSHOT_SHRINK_OVERRIDE_HEADER: string
export declare const SNAPSHOT_EXPECTED_SHA256_HEADER: string
export declare function isBlockedSsrfHost(hostname: string): boolean
export declare function validateUpstreamUrl(
  value: unknown,
  format: string,
  kind?: 'completion' | 'models',
): URL
export declare function proxyRequest(request: Request, options?: ProxyOptions): Promise<Response>
export declare function parseOrigins(value?: string): string[]
export declare function resetRateLimitBuckets(): void
declare const worker: {
  fetch(
    request: Request,
    env?: {
      readonly ALLOWED_ORIGINS?: string
      readonly PROXY_RATE_LIMITER?: ProxyOptions['rateLimiter']
      readonly ATTESTATION_KV?: AttestationKvBinding
      readonly ATTESTATION_WRITE_TOKEN?: string
    },
  ): Promise<Response>
}
export default worker
