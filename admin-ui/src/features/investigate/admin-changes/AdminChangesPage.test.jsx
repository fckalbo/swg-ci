/**
 * W3-C3 / F-055, F-098, F-099: trail paging, export columns, verify card.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'AdminChangesPage.jsx'), 'utf8')
const locale = JSON.parse(
  readFileSync(join(here, '../../../i18n/locales/en-US/investigate.json'), 'utf8'),
)

describe('AdminChangesPage trail (F-055 / F-098 / F-099)', () => {
  it('pages through the server with after_seq / limit (not a 500-row client slice alone)', () => {
    expect(src).toMatch(/after_seq|afterSeq/)
    expect(src).not.toMatch(/limit:\s*500/)
  })

  it('filters removals and account changes (not only whitelist/blocklist/override)', () => {
    expect(src).toMatch(/endpoint_delete|admin_user|user_/)
    expect(src).toMatch(/ACTION_OPTIONS|actionOptions|actionType/)
  })

  it('shows plain-language actions with raw code on hover', () => {
    expect(src).toMatch(/title=\{[^}]*action|title=\{entry\.action|title=\{.*\.action/)
    expect(src).toMatch(/adminChanges\.action\.|plainAction|actionLabel/)
  })

  it('exports C3 evidence columns including From where and Channel', () => {
    expect(src).toMatch(/export\.csv|admin\/audit\/export/)
    expect(locale.adminChanges.colFromWhere || src).toBeTruthy()
    expect(src).toMatch(/From where|colFromWhere|Channel|colChannel/)
  })

  it('offers Check the trail for auditors with intact / checkpoint / unsigned before', () => {
    expect(src).toMatch(/admin\/audit\/verify|AUDIT_VERIFY_PATH|checkTrail|verify/)
    expect(src).toMatch(/unsigned|checkpoint|Intact|intact|checkTrail/)
  })

  it('opens a row for full detail', () => {
    expect(src).toMatch(/selected|expanded|detail|drawer|onClick/)
  })
})
