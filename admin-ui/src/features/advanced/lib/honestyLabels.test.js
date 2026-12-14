import { describe, expect, it } from 'vitest'
import { SENSOR_LABEL_KEYS, SENSOR_STATUS_KEYS, formatFlagDetailLines, labelKeyForId } from './honestyLabels.js'

/** Fixture ids from sidecar/app/honesty/routes.py sensor matrix. */
export const HONESTY_SENSOR_FIXTURE = [
  'clamav',
  'blocky',
  'opa',
  'pomerium',
  'correlator',
  'casb_ai_safe',
  'saas_data_posture',
]

describe('honestyLabels', () => {
  it('maps every production sensor id', () => {
    for (const id of HONESTY_SENSOR_FIXTURE) {
      expect(labelKeyForId(id, SENSOR_LABEL_KEYS)).toMatch(/^honesty\.sensors\./)
    }
  })

  it('returns empty for unknown ids', () => {
    expect(labelKeyForId('phish_warn', SENSOR_LABEL_KEYS)).toBe('')
    expect(labelKeyForId('web_filter', SENSOR_LABEL_KEYS)).toBe('')
  })

  it('formats flag detail without stringifying the whole object', () => {
    const lines = formatFlagDetailLines({ ff_x: true, count: 3 })
    expect(lines).toEqual([
      { key: 'ff_x', value: 'true' },
      { key: 'count', value: '3' },
    ])
  })

  it('labels the seven AI guard doctor rows and their statuses', () => {
    for (const id of [
      'ai_guard_health',
      'ai_guard_isolation',
      'ai_guard_cluster',
      'ai_guard_policy',
      'ai_guard_drill',
      'ai_guard_chain',
      'ai_guard_gap',
    ]) {
      expect(labelKeyForId(id, SENSOR_LABEL_KEYS)).toMatch(/^honesty\.sensors\.aiGuard/)
    }
    for (const status of ['down', 'fail', 'unknown']) {
      expect(labelKeyForId(status, SENSOR_STATUS_KEYS)).toMatch(/^honesty\.sensor/)
    }
  })
})
