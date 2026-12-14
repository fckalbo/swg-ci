/**
 * @param {unknown} line
 * @returns {{ ts: string, message: string }}
 */
export function formatLogLine(line) {
  if (typeof line === 'string') {
    try {
      const obj = JSON.parse(line)
      if (obj && typeof obj === 'object') {
        return {
          ts: String(obj.timestamp || obj.ts || obj.time || ''),
          message: String(obj.message || obj.msg || obj.error || line),
        }
      }
    } catch {
      /* plain */
    }
    return { ts: '', message: line }
  }
  if (line && typeof line === 'object') {
    return {
      ts: String(line.timestamp || line.ts || line.time || ''),
      message: String(line.message || line.msg || line.error || '[log line]'),
    }
  }
  return { ts: '', message: String(line ?? '') }
}
