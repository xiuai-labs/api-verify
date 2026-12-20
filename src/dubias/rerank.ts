import wasmBase64 from './rerank-wasm.generated.ts'

type RerankKernel = {
  readonly memory: WebAssembly.Memory
  readonly allocate: (words: number) => number
  readonly adjust: () => number
  readonly adjust_v2: () => number
}

let cachedKernel: RerankKernel | undefined

function decodeBase64ToBytes(encoded: string): Uint8Array {
  const binary = atob(encoded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

function getKernel(): RerankKernel {
  if (!cachedKernel) {
    const bytes = decodeBase64ToBytes(wasmBase64)
    const module = new WebAssembly.Module(bytes as BufferSource)
    cachedKernel = new WebAssembly.Instance(module).exports as unknown as RerankKernel
  }
  return cachedKernel
}

export function packGroup(answers: readonly (readonly number[])[]): number[] {
  return answers.flatMap((values) => [values.length, ...values])
}

export function rerank(
  scores: readonly number[],
  answers: readonly (readonly number[])[],
  references: readonly (readonly number[])[],
  version: 1 | 2,
): number[] {
  if (answers.length !== 3 || answers.some((x) => x.length < 80)) return [...scores]
  const top = scores
    .map((_, i) => i)
    .sort((a, b) => (scores[b] ?? 0) - (scores[a] ?? 0))
    .slice(0, 4)
  const query = packGroup(answers)
  const size = 1 + top.reduce((n, i) => n + (references[i]?.length ?? 0), 0) + query.length
  const api = getKernel()
  const offset = api.allocate(size)
  const input = new Uint32Array(api.memory.buffer, offset, size)
  input[0] = top.length
  let pos = 1
  for (const i of top) {
    const ref = references[i] ?? []
    input.set(ref, pos)
    pos += ref.length
  }
  input.set(query, pos)
  const output = version === 2 ? api.adjust_v2() : api.adjust()
  if (!output) throw new Error('Invalid reference groups for shortlist ranking')
  const delta = new Float64Array(api.memory.buffer, output, top.length)
  const ranking = [...scores]
  top.forEach((i, j) => {
    ranking[i] = (ranking[i] ?? 0) + (delta[j] ?? 0)
  })
  if (!ranking.every(Number.isFinite)) throw new Error('Invalid shortlist ranking')
  return ranking
}
