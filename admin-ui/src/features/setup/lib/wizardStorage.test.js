import { beforeEach, describe, expect, it, vi } from 'vitest'

const store = new Map()
vi.stubGlobal('localStorage', {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
  clear: () => store.clear(),
})
import {
  clearWizardProgress,
  loadWizardProgress,
  saveWizardProgress,
} from './wizardStorage.js'

describe('wizardStorage', () => {
  beforeEach(() => {
    store.clear()
    clearWizardProgress()
  })

  it('round-trips progress', () => {
    saveWizardProgress({ stepId: 'network', summaries: { license: 'Business' } })
    expect(loadWizardProgress()?.stepId).toBe('network')
  })

})
