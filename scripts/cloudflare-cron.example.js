export default {
  async scheduled(_controller, env, ctx) {
    if (!env.XIUAI_VERIFY_API_KEY || !env.ATTESTATION_BUCKET) {
      throw new Error('Configure XIUAI_VERIFY_API_KEY and ATTESTATION_BUCKET secrets first.')
    }
    ctx.waitUntil(
      (async () => {
        const response = await fetch(`${env.VERIFY_RUNNER_URL}/run-attestation`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${env.XIUAI_VERIFY_API_KEY}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ endpoint: 'https://router-api.xiu.ai', cadenceHours: 24 }),
        })
        if (!response.ok) {
          throw new Error(`Attestation runner failed with HTTP ${response.status}`)
        }
        const snapshotText = await response.text()
        await env.ATTESTATION_BUCKET.put('attestation.json', snapshotText, {
          httpMetadata: { contentType: 'application/json; charset=utf-8' },
        })
      })(),
    )
  },
}
