import { api } from '@/shared/lib/api.js'

/** Installed version, update phase, stored update file and Long task (superadmin). */
export async function getUpdateStatus() {
  const { data } = await api.get('/api/update/status')
  return data
}

/**
 * Stream the update file (a POSIX tar) as the raw request body: no multipart, so
 * nothing is spooled in the browser or the sidecar container.
 * @param {File} file
 * @param {(done: number, total: number) => void} [onProgress]
 */
export async function uploadUpdateFile(file, onProgress) {
  const { data } = await api.post('/api/update/upload', file, {
    headers: {
      'Content-Type': 'application/x-tar',
      'X-Amastan-Filename': encodeURIComponent(file.name || '').slice(0, 128),
    },
    timeout: 0,
    onUploadProgress: (e) => {
      if (onProgress && e && typeof e.loaded === 'number') onProgress(e.loaded, file.size)
    },
  })
  return data
}

/** @param {string} uploadId */
export async function verifyUpdateFile(uploadId) {
  const { data } = await api.post('/api/update/verify', { upload_id: uploadId }, { timeout: 30 * 60_000 })
  return data
}

/** @param {string} uploadId */
export async function applyUpdateFile(uploadId) {
  const { data } = await api.post(
    '/api/update/start',
    { upload_id: uploadId, action: 'apply' },
    { timeout: 30 * 60_000 },
  )
  return data
}

export async function rollbackUpdate() {
  const { data } = await api.post('/api/update/rollback', { confirm: true }, { timeout: 5 * 60_000 })
  return data
}
