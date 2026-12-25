import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { contrast, flatRules, readIndexCss, resolvedTokens, tokenBlocks } from '@/test/cssTokens.js'

/**
 * W8 finding (CTO RULING W8 S12 FRAMES 2): the dark count badge was under 3:1 as a shape
 * (critical #b8372d 3.17 on the bar, warning #925a00 3.22). Approved: dark critical #f08a80,
 * dark warning #f0b65a, digit #0e151c; light unchanged (#b3261e / #925a00, white digit).
 *
 * The badge gets its own tokens. The verdict fills stay as they are, because danger buttons and
 * verdict arches put white text on them.
 *
 * WCAG 2.2 AA: the badge shape is a graphic that carries meaning, 3:1 against what is behind it
 * (1.4.11); the digit is text, 4.5:1 against the badge (1.4.3).
 */

const SRC = fileURLToPath(new URL('./', import.meta.url))
const MODES = /** @type {const} */ (['light', 'dark'])
const T = { light: resolvedTokens('light'), dark: resolvedTokens('dark') }

const FILLS = ['--badge-critical', '--badge-warning']
/** Everything the badge can sit on. */
const BEHIND = [
  ['--slate-ground', 'the top bar'],
  ['--panel', 'a panel'],
  ['--panel-raised', 'the bell panel and menus'],
  ['--panel-sunk', 'the bell button on hover'],
  ['--petrol-wash', 'the bell button while its panel is open'],
]

describe('count badge contrast (both modes)', () => {
  for (const mode of MODES) {
    for (const fill of FILLS) {
      for (const [bg, where] of BEHIND) {
        it(`${mode}: ${fill} shape on ${bg} is at least 3:1 (${where})`, () => {
          expect(contrast(T[mode][fill], T[mode][bg]), `${T[mode][fill]} on ${T[mode][bg]}`).toBeGreaterThanOrEqual(3)
        })
      }
      it(`${mode}: the digit (--on-badge) on ${fill} is at least 4.5:1`, () => {
        expect(contrast(T[mode]['--on-badge'], T[mode][fill]), `${T[mode]['--on-badge']} on ${T[mode][fill]}`).toBeGreaterThanOrEqual(4.5)
      })
    }
  }
})

describe('count badge token values (approved by the CTO)', () => {
  it('light is unchanged: #b3261e and #925a00 with a white digit', () => {
    expect(T.light['--badge-critical']).toBe('#b3261e')
    expect(T.light['--badge-warning']).toBe('#925a00')
    expect(T.light['--on-badge']).toBe('#ffffff')
  })

  it('dark: #f08a80 and #f0b65a with a #0e151c digit', () => {
    expect(T.dark['--badge-critical']).toBe('#f08a80')
    expect(T.dark['--badge-warning']).toBe('#f0b65a')
    expect(T.dark['--on-badge']).toBe('#0e151c')
  })

  it('the dark block declares the badge tokens itself (a var() set on :root would keep the light value)', () => {
    const css = readIndexCss()
    const dark = flatRules(css).find((r) => r.selector === '.dark, .ksar-dark')
    expect(dark, 'the dark token block').toBeTruthy()
    for (const name of [...FILLS, '--on-badge']) expect(dark.body, name).toMatch(new RegExp(`${name}:`))
    expect(Object.keys(tokenBlocks(css).light)).toEqual(expect.arrayContaining([...FILLS, '--on-badge']))
  })

  it('the verdict fills are not changed by this fix', () => {
    expect(T.light['--verdict-block-fill']).toBe('#b3261e')
    expect(T.dark['--verdict-block-fill']).toBe('#b8372d')
    expect(T.light['--verdict-safe-fill']).toBe('#925a00')
    expect(T.dark['--verdict-safe-fill']).toBe('#925a00')
  })

  it('the Tailwind theme exposes the badge tokens as colours', () => {
    const theme = flatRules(readIndexCss()).find((r) => r.selector === '@theme inline')
    expect(theme, '@theme inline block').toBeTruthy()
    for (const name of ['badge-critical', 'badge-warning', 'on-badge']) {
      expect(theme.body, name).toContain(`--color-${name}: var(--${name});`)
    }
  })
})

describe('every count badge uses the badge tokens, not the verdict fills', () => {
  const BADGES = [
    ['features/alerts/bell/BellButton.jsx', 'top-bar bell'],
    ['features/system/alerts/NotificationBell.jsx', 'system alerts bell'],
    ['features/tasks/TasksButton.jsx', 'tasks count'],
  ]
  for (const [file, what] of BADGES) {
    it(`${what} (${file})`, () => {
      const src = readFileSync(join(SRC, file), 'utf8')
      expect(src, 'critical badge').toMatch(/\bbg-badge-critical\b/)
      expect(src, 'digit colour').toMatch(/\btext-on-badge\b/)
      expect(src, 'no verdict fill left on a badge').not.toMatch(/\bbg-(block|safe)-fill\b/)
      // A class string with a badge fill carries the badge digit colour, never white-on-fill.
      const strings = [...src.matchAll(/(['"`])((?:(?!\1)[^\n])*)\1/g)].map((m) => m[2])
      for (const cls of strings.filter((c) => /\bbg-badge-/.test(c))) {
        expect(cls, 'badge string').not.toMatch(/text-\[var\(--on-fill\)\]/)
      }
    })
  }
  it('the bells put the badge digit colour on the badge, not white-on-fill', () => {
    for (const file of ['features/alerts/bell/BellButton.jsx', 'features/system/alerts/NotificationBell.jsx']) {
      expect(readFileSync(join(SRC, file), 'utf8'), file).not.toMatch(/text-\[var\(--on-fill\)\]/)
    }
  })
  it('the bells colour a warning badge with the warning token', () => {
    for (const file of ['features/alerts/bell/BellButton.jsx', 'features/system/alerts/NotificationBell.jsx']) {
      expect(readFileSync(join(SRC, file), 'utf8'), file).toMatch(/\bbg-badge-warning\b/)
    }
  })
})
