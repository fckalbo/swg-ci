// W9-5b part 4 round 2 (FINDING W9-AM-NOTIFY-SILENT-DROP): the alert notices path row on Health
// (sidecar metrics_api _alerts_notify_path_rows). A console & history row, shown with its own status,
// and plain words for every reason the sidecar gives (rulings R4, R5: never the raw code; an unknown
// reason on a red row reads "cannot tell", never nothing).
import { describe, expect, it } from 'vitest'
import en from '@/i18n/locales/en-US/system.json'
import fr from '@/i18n/locales/fr-FR/system.json'
import ar from '@/i18n/locales/ar-SA/system.json'
import { groupHealthComponents } from './healthPlainGroups.js'
import { healthComponentLabel, healthRowNote } from './healthComponentLabel.js'

const NOT_READY =
  'The management egress is closed: alert notices to PagerDuty, Slack or your webhook are held and retried every 5 minutes; a notice for a problem that clears before the egress reopens is never sent.'
const DEGRADED = 'The management egress is failing; notices still leave and stop if it does not recover.'
const NOTE_KEYS = ['ready', 'degraded', 'notReady', 'egressNotUsed', 'noOutbound', 'cannotTellReceivers', 'cannotTellEgress']

/** A t() over one bundle: the key's text, or the key itself when it is missing. */
function tFor(bundle) {
  return (key, opts) => {
    const v = key.split('.').reduce((o, p) => (o && typeof o === 'object' ? o[p] : undefined), bundle)
    if (typeof v === 'string') return v.replace(/\{\{(\w+)\}\}/g, (_m, k) => String(opts?.[k] ?? ''))
    return typeof opts === 'string' ? opts : key
  }
}
const t = tFor(en)
const row = (status, reason) => ({ id: 'alerts_notify_path', name: 'Alert notices path', status, ...(reason ? { reason } : {}) })

describe('alert notices path on Health (W9-5b)', () => {
  it.each(['unhealthy', 'not_configured', 'healthy'])('places alerts_notify_path (%s) in the console group', (status) => {
    const groups = groupHealthComponents({ components: [row(status, 'egress_not_ready:x'), { id: 'redis', status: 'healthy' }] })
    const consoleRows = groups.find((g) => g.id === 'console')?.rows ?? []
    expect(consoleRows.find((r) => r.id === 'alerts_notify_path')?.status).toBe(status)
    for (const g of groups.filter((x) => x.id !== 'console')) {
      expect(g.rows.map((r) => r.id)).not.toContain('alerts_notify_path')
    }
  })

  it('has a plain label in en-US, fr-FR and ar-SA, and the Arabic is Arabic', () => {
    for (const [lng, bundle] of [
      ['en-US', en],
      ['fr-FR', fr],
      ['ar-SA', ar],
    ]) {
      const label = bundle?.healthPage?.components?.alerts_notify_path
      expect(typeof label === 'string' && label.trim().length > 0, `${lng} label`).toBe(true)
    }
    expect(healthComponentLabel('alerts_notify_path', 'unhealthy', t)).toBe('Alert notices path')
    expect(ar.healthPage.components.alerts_notify_path).toMatch(/[؀-ۿ]/)
  })

  it.each([
    [row('unhealthy', 'egress_not_ready:the management NIC has no address'), NOT_READY],
    [row('unhealthy', 'egress_degraded:unknown'), DEGRADED],
    [row('healthy'), 'Alert notices leave by the management address.'],
  ])('says the ruled words (%#)', (r, text) => {
    expect(healthRowNote(r, t)).toBe(text)
  })

  it.each([
    ['not_configured', 'egress_not_used', 'egressNotUsed'],
    ['not_configured', 'no_outbound_receiver', 'noOutbound'],
    ['unhealthy', 'cannot_tell:receivers', 'cannotTellReceivers'],
    ['unhealthy', 'cannot_tell:egress', 'cannotTellEgress'],
    ['unhealthy', 'something_new', 'cannotTellEgress'],
    ['unhealthy', undefined, 'cannotTellEgress'],
  ])('a %s row with reason %s says %s', (status, reason, key) => {
    expect(healthRowNote(row(status, reason), t)).toBe(en.healthPage.alertsNotifyPath[key])
  })

  it('has every note in en-US, fr-FR and ar-SA; the Arabic is Arabic and not the French', () => {
    for (const key of NOTE_KEYS) {
      for (const [lng, bundle] of [
        ['en-US', en],
        ['fr-FR', fr],
        ['ar-SA', ar],
      ]) {
        const v = bundle?.healthPage?.alertsNotifyPath?.[key]
        expect(typeof v === 'string' && v.trim().length > 0, `${lng} ${key}`).toBe(true)
      }
      expect(ar.healthPage.alertsNotifyPath[key], key).toMatch(/[؀-ۿ]/)
      expect(ar.healthPage.alertsNotifyPath[key], key).not.toBe(fr.healthPage.alertsNotifyPath[key])
    }
    expect(en.healthPage.alertsNotifyPath.notReady).toBe(NOT_READY)
    expect(en.healthPage.alertsNotifyPath.degraded).toBe(DEGRADED)
    for (const bundle of [en, fr, ar]) {
      expect(bundle.healthPage.alertsNotifyPath.notReady).toMatch(/5/)
    }
  })
})
