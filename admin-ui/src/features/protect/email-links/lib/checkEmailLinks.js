/**
 * Email links › Test (C-01): each link goes through the real dry-run decision, the same policy path
 * the gateway uses (POST /admin/classify/test: lists, overrides, categories; no Activity, cache or
 * audit writes; admin write rate limit). Never the setup-wizard canary, which always says "allow".
 * A failed call or an answer without a verdict is an error, never a verdict.
 */
export const EMAIL_LINK_TEST_PATH = '/admin/classify/test'
export const EMAIL_LINK_TEST_MAX = 10

/**
 * @param {unknown} data
 * @param {string} url
 */
function rowFromAnswer(url, data) {
  const d = /** @type {Record<string, unknown> | null} */ (data && typeof data === 'object' ? data : null)
  const verdict = typeof d?.verdict === 'string' ? d.verdict.trim().toLowerCase() : ''
  const status = typeof d?.status === 'string' ? d.status : 'ok'
  if (!verdict || status !== 'ok') {
    return { url, verdict: null, decidedBy: null, score: null, error: { kind: 'no_verdict' } }
  }
  return {
    url,
    verdict,
    decidedBy: typeof d?.decided_by === 'string' && d.decided_by ? d.decided_by : null,
    score: typeof d?.score === 'number' ? d.score : null,
    error: null,
  }
}

/**
 * @param {string[]} urls
 * @param {{ post: (path: string, body: { url: string }) => Promise<{ data: unknown }>, formatError: (err: unknown) => string }} deps
 */
export async function checkEmailLinks(urls, { post, formatError }) {
  const rows = []
  for (const url of (urls || []).slice(0, EMAIL_LINK_TEST_MAX)) {
    try {
      const { data } = await post(EMAIL_LINK_TEST_PATH, { url })
      rows.push(rowFromAnswer(url, data))
    } catch (err) {
      rows.push({ url, verdict: null, decidedBy: null, score: null, error: { kind: 'request', message: formatError(err) } })
    }
  }
  return rows
}
