/** Resolve a live sidecar base URL for API e2e (env override or :8000 / :8010 probe). */
export async function resolveSidecarBaseUrl(): Promise<string> {
  const fromEnv = (process.env.E2E_SIDECAR_URL || '').trim().replace(/\/$/, '')
  if (fromEnv) {
    await probeHealth(fromEnv)
    return fromEnv
  }
  const candidates = ['http://127.0.0.1:8000', 'http://127.0.0.1:8010']
  let lastErr: unknown
  for (const base of candidates) {
    try {
      await probeHealth(base)
      return base
    } catch (err) {
      lastErr = err
    }
  }
  throw new Error(
    [
      'Sidecar not reachable. Tried: ' + candidates.join(', '),
      'Start: docker compose --profile single up -d sidecar  (or ha → sidecar-a on :8010)',
      `Error: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`,
    ].join('\n')
  )
}

async function probeHealth(base: string): Promise<void> {
  const url = `${base}/health`
  const timeoutMs = Number(process.env.E2E_SIDECAR_WAIT_MS || '3000')
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, { signal: controller.signal })
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`)
    }
  } finally {
    clearTimeout(timer)
  }
}
