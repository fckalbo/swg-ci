/**
 * W9-5 phase 2: small pure helpers for the chat channel and PagerDuty cards (no user-facing text).
 */

/** Plain-HTTP link forms the server refuses (plain_http, design §1.1). */
const PLAIN_HTTP = /^(?:http|json|xml|form):\/\//i
/** What the webhook form accepts: an https link or its jsons:// form. */
const HTTPS_FORM = /^(?:https|jsons):\/\//i

/** @param {string} link */
export function isPlainHttpLink(link) {
  return PLAIN_HTTP.test(String(link || '').trim())
}

/** @param {string} link */
export function isHttpsWebhookLink(link) {
  return HTTPS_FORM.test(String(link || '').trim())
}

/**
 * The host a link posts to (for "This message leaves your network to <host>"), or '' when it cannot
 * be read. Only the host: never the path or a query, which may hold the secret.
 *
 * @param {string} link
 */
export function linkHost(link) {
  const s = String(link || '').trim().replace(/^jsons:\/\//i, 'https://')
  try {
    const u = new URL(s)
    return u.protocol === 'https:' ? u.hostname : ''
  } catch {
    return ''
  }
}

/**
 * The host shown in a channel label (`jsons://host/••••`), for the admin-given webhook only. Other
 * labels carry an id, not a host.
 *
 * @param {{ type?: string | null, label?: string }} channel
 */
export function labelHost(channel) {
  if (channel?.type !== 'webhook') return ''
  const m = String(channel.label || '').match(/^[a-z][a-z0-9+.-]*:\/\/([^/\s]+)\//i)
  return m ? m[1] : ''
}

/**
 * The fixed refusal code in a server answer (`refused (code): …`, chat.ChannelRefused and
 * egress_pin.AddressRefused), or ''. The rest of the text may name a host, so it is not shown.
 *
 * @param {unknown} err
 */
export function refusalCode(err) {
  const detail = /** @type {any} */ (err)?.response?.data?.detail
  const m = typeof detail === 'string' ? detail.match(/^refused \(([a-z_]+)\)/) : null
  return m ? m[1] : ''
}

/**
 * A chat reason code as its fixed phrase: mailSettings.chatReason.<code>, or chatReasonOther with the
 * code when the console has no phrase for it (never the bare code, never the server's English text).
 * One rule for the channel rows and the delivery log.
 *
 * @param {(key: string, opts?: object) => string} t
 * @param {{ exists: (key: string) => boolean }} i18n
 * @param {string | null | undefined} code
 */
export function chatReasonPhrase(t, i18n, code) {
  return code && i18n.exists(`mailSettings.chatReason.${code}`)
    ? t(`mailSettings.chatReason.${code}`)
    : t('mailSettings.chatReasonOther', { code: code || '?' })
}

/** PagerDuty Events API v2 integration keys: 20-64 letters and digits (pagerduty.check_key). */
export function looksLikePagerDutyKey(key) {
  return /^[A-Za-z0-9]{20,64}$/.test(String(key || ''))
}

/**
 * The row status the card shows: refused (fails the link check, never sent to), sent, not-sent
 * (last attempt failed or was refused by the pin) or not-tested.
 *
 * @param {{ status?: string, last_result?: string | null }} channel
 */
export function channelStatus(channel) {
  if (channel?.status === 'refused') return 'refused'
  if (channel?.last_result === 'sent') return 'sent'
  if (channel?.last_result === 'failed' || channel?.last_result === 'refused') return 'not-sent'
  return 'not-tested'
}

/**
 * W9-5b: why a change of one channel (new link or new name) was not applied because the list moved
 * under the console: 409 channel_moved (the row at that index is another one) is "moved", 404
 * no_such_channel is "gone"; anything else is ''. The console then reads the list again.
 *
 * @param {unknown} err
 */
export function changeConflict(err) {
  const status = /** @type {any} */ (err)?.response?.status
  if (status === 409) return 'moved'
  if (status === 404) return 'gone'
  return ''
}

/**
 * W9-5b §3.2: the PagerDuty failed-pages count, or null when there is none to show (no receiver
 * loaded, alert service not answering, or a value that is not a count). Never turns null into 0.
 *
 * @param {{ failed_pages?: unknown } | null | undefined} st
 */
export function failedPagesCount(st) {
  const n = st?.failed_pages
  return Number.isInteger(n) && /** @type {number} */ (n) >= 0 ? /** @type {number} */ (n) : null
}

/**
 * W9-5b §3: the 409 state of a test page that was not sent (not_available, not_configured,
 * key_unreadable, region_not_valid), or ''.
 *
 * @param {unknown} err
 */
export function pagerDutyTestRefusal(err) {
  const r = /** @type {any} */ (err)?.response
  const state = r?.status === 409 && r?.data?.detail && typeof r.data.detail === 'object' ? r.data.detail.state : ''
  return typeof state === 'string' && /^[a-z_]+$/.test(state) ? state : ''
}
