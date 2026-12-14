/**
 * W3-C3 / P-i: after Save, dirty clears so no Leave site? prompt.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const src = readFileSync(join(here, 'HowOftenPanel.jsx'), 'utf8')

describe('HowOftenPanel save clears dirty (P-i)', () => {
  it('aligns draft with the merged query cache after save (no Leave-site after Saved)', () => {
    // Bug: setDraft(data) from PUT omits category_order/frequencies that GET adds → dirty stays true.
    expect(src).toMatch(/onSuccess/)
    const onSuccess = src.slice(src.indexOf('onSuccess'))
    const block = onSuccess.slice(0, onSuccess.indexOf('onError'))
    // Must merge into the cache first, then setDraft from that merged object (or compare prefs-only).
    expect(block).toMatch(/setQueryData/)
    expect(block).toMatch(/setDraft\(\s*(next|merged|cached)/)
  })
})
