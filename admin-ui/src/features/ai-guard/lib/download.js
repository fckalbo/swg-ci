import { api } from '@/shared/lib/api.js'

/**
 * Download a file through the authenticated client: fetch it as a blob (the session or bearer token travels in
 * the request headers, never in a URL) and save it under `filename`. The bytes are saved exactly as served, which
 * matters for the signed report and the signatures.
 * @param {string} path
 * @param {string} filename
 */
export async function downloadBlob(path, filename) {
  const res = await api.get(path, { responseType: 'blob' })
  const blob = res.data instanceof Blob ? res.data : new Blob([res.data])
  const url = URL.createObjectURL(blob)
  try {
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.rel = 'noopener'
    document.body.appendChild(a)
    a.click()
    a.remove()
  } finally {
    URL.revokeObjectURL(url)
  }
}
