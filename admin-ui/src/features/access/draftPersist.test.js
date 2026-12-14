import { afterEach, describe, expect, it } from 'vitest'
import {
  clearDraftEffects,
  loadDraftEffects,
  saveDraftEffects,
} from './draftPersist.js'

describe('draftPersist', () => {
  afterEach(() => {
    clearDraftEffects('inside', 'local:g1')
  })

  it('round-trips effects including none', () => {
    saveDraftEffects('inside', 'local:g1', {
      'local:g1|private_app:a': 'allow',
      'local:g1|private_app:b': 'none',
      'local:g1|private_app:c': 'block',
    })
    const loaded = loadDraftEffects('inside', 'local:g1')
    expect(loaded['local:g1|private_app:a']).toBe('allow')
    expect(loaded['local:g1|private_app:b']).toBe('none')
    expect(loaded['local:g1|private_app:c']).toBe('block')
  })

  it('clears empty drafts', () => {
    saveDraftEffects('inside', 'local:g1', { 'local:g1|private_app:a': 'allow' })
    saveDraftEffects('inside', 'local:g1', {})
    expect(loadDraftEffects('inside', 'local:g1')).toBeNull()
  })
})
