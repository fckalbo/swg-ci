import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { contrast, flatRules, readIndexCss, resolvedTokens, tokenBlocks } from '@/test/cssTokens.js'

/**
 * W8 "Your console" design fixes, spec §2.3 / §11.6 (RT1–RT12) and the CTO decisions D1–D4
 * (team/design/console-w8/implementation-spec.md). The values are read from src/index.css itself.
 *
 * WCAG 2.2 AA: text 4.5:1 (1.4.3); focus rings, edges, strokes, dots and chart marks 3:1 (1.4.11).
 * Arabic (RTL) uses the same tokens: index.css has no direction- or language-specific colour.
 */

const MODES = /** @type {const} */ (['light', 'dark'])
const T = { light: resolvedTokens('light'), dark: resolvedTokens('dark') }

/** [foreground, background, where it is used] — text, 4.5:1. */
const TEXT_PAIRS = [
  ['--ink', '--panel', 'body text, titles'],
  ['--ink', '--panel-raised', 'bell panel, drawer and menus'],
  ['--ink-slate', '--panel', 'secondary text'],
  ['--ink-slate', '--slate-ground', 'rail text, page subtitles'],
  ['--ink-slate', '--panel-sunk', 'text in a sunk row'],
  ['--ink-slate', '--not-measured-wash', 'text inside a not-measured tile'],
  ['--ink-faint', '--not-measured-wash', 'source line inside a not-measured tile'],
  ['--petrol', '--not-measured-wash', '"Why?" link inside a not-measured tile'],
  ['--ink-faint', '--panel', 'captions, source lines (ink-3)'],
  ['--ink-faint', '--slate-ground', 'captions on the page ground'],
  ['--ink-faint', '--panel-sunk', 'captions in a sunk row'],
  ['--ink-faint', '--petrol-wash', 'caption in a selected row or chip'],
  ['--ink-faint', '--verdict-allow-wash', 'caption in an allow chip'],
  ['--ink-faint', '--verdict-safe-wash', 'caption in a warning chip (RT: dark ink-3 was 4.49)'],
  ['--ink-faint', '--sev-info-wash', 'caption in an info chip'],
  ['--petrol', '--panel', 'links'],
  ['--petrol', '--petrol-wash', 'selected tab, filter or chip label'],
  ['--chip-selected-fg', '--chip-selected-bg', 'selected chip label (D3 pale petrol)'],
  ['--sidebar-accent-foreground', '--sidebar-accent', 'active nav label'],
  ['--sidebar-foreground', '--sidebar-accent', 'active nav label (ink)'],
  ['--on-fill', '--petrol-fill', 'primary button'],
  ['--on-fill', '--petrol-fill-hover', 'primary button hover (RT2)'],
  ['--primary-foreground', '--primary', 'shadcn primary button'],
  ['--on-fill', '--verdict-allow-fill', 'white on allow-fill (allow verdict arch, done step)'],
  ['--on-fill', '--verdict-block-fill', 'danger-confirm button, critical count badge'],
  ['--on-fill', '--verdict-safe-fill', 'warning count badge'],
  ['--verdict-allow', '--panel', 'allow verdict word'],
  ['--verdict-allow', '--verdict-allow-wash', 'allow chip'],
  ['--verdict-block', '--panel', 'critical word'],
  ['--verdict-block', '--verdict-block-wash', 'critical chip'],
  ['--verdict-safe', '--panel', 'warning word'],
  ['--verdict-safe', '--verdict-safe-wash', 'warning chip'],
  ['--sev-info', '--sev-info-wash', 'info chip (neutral slate)'],
  ['--sev-info', '--panel', 'info word'],
  ['--not-measured', '--not-measured-wash', '"Not measured" label'],
  ['--not-measured', '--panel', '"Not measured" label on a panel'],
  ['--toast-fg', '--toast-bg', 'toast'],
]

/** [foreground, background, where it is used] — UI parts, 3:1. */
const UI_PAIRS = [
  ['--ring', '--panel', 'focus ring on a panel'],
  ['--ring', '--slate-ground', 'focus ring on the page ground'],
  ['--ring', '--panel-sunk', 'focus ring on a sunk row'],
  ['--ring', '--sidebar-accent', 'focus ring on the active nav entry'],
  ['--sidebar-primary', '--sidebar-accent', 'active nav rule (rail-mark, RT1)'],
  ['--chip-selected-edge', '--panel', 'selected chip 1 px edge (D3)'],
  ['--chip-selected-edge', '--chip-selected-bg', 'selected chip edge on its own wash'],
  ['--not-measured-stroke', '--panel', 'not-measured dashed edge (RT3)'],
  ['--not-measured-stroke', '--slate-ground', 'not-measured dashed edge on the ground (RT3)'],
  ['--not-measured-stroke', '--not-measured-wash', 'not-measured dashed edge on its wash (RT3)'],
  ['--control-edge', '--panel', 'checkbox and input edge'],
  ['--unread-dot', '--panel', 'unread dot'],
  ['--chart-1', '--panel', 'neutral series (Allowed)'],
  ['--chart-5', '--panel', 'second neutral series'],
  ['--chart-neutral-2', '--panel', 'second neutral series'],
  ['--verdict-allow', '--panel', 'allow series, status dot'],
  ['--verdict-block', '--panel', 'blocked series, critical dot'],
  ['--verdict-safe', '--panel', 'opened-safely series, warning dot'],
  ['--progress-running', '--progress-track', 'running task bar'],
]

function ratio(mode, fg, bg) {
  return contrast(T[mode][fg], T[mode][bg])
}

describe('W8 §2.4: contrast of every token pair the console uses (WCAG 2.2 AA)', () => {
  for (const mode of MODES) {
    for (const [fg, bg, use] of TEXT_PAIRS) {
      it(`${mode}: text ${fg} on ${bg} is at least 4.5:1 (${use})`, () => {
        expect(ratio(mode, fg, bg), `${T[mode][fg]} on ${T[mode][bg]}`).toBeGreaterThanOrEqual(4.5)
      })
    }
    for (const [fg, bg, use] of UI_PAIRS) {
      it(`${mode}: UI ${fg} on ${bg} is at least 3:1 (${use})`, () => {
        expect(ratio(mode, fg, bg), `${T[mode][fg]} on ${T[mode][bg]}`).toBeGreaterThanOrEqual(3)
      })
    }
  }
})

describe('W8 §11.6 token values (RT1–RT12, CTO D1–D4)', () => {
  it('RT1: the dark active-nav rule (rail-mark) is #5fb3c9', () => {
    expect(T.dark['--sidebar-primary']).toBe('#5fb3c9')
    expect(T.light['--sidebar-primary']).toBe('#0e5a6e')
  })

  it('RT2: the dark primary hover is the literal #166478 (not a colour-mix)', () => {
    expect(tokenBlocks().dark['--petrol-fill-hover']).toBe('#166478')
    expect(T.light['--petrol-fill-hover']).toBe('#0a4757')
  })

  it('allow-fill (CTO W8 lead Q3): #1b7340 light, #1f7a47 dark, white text on it at least 4.5:1', () => {
    expect(T.light['--verdict-allow-fill']).toBe('#1b7340')
    expect(T.dark['--verdict-allow-fill']).toBe('#1f7a47')
    for (const mode of MODES) {
      expect(T[mode]['--on-fill']).toBe('#ffffff')
      expect(ratio(mode, '--on-fill', '--verdict-allow-fill')).toBeGreaterThanOrEqual(4.5)
    }
  })

  it('D1: ink-3 is #5e6e7c light and #8a9aa8 dark', () => {
    expect(T.light['--ink-faint']).toBe('#5e6e7c')
    expect(T.dark['--ink-faint']).toBe('#8a9aa8')
  })

  it('RT3: the not-measured family exists in both modes, with the stroke on control-edge', () => {
    expect([T.light['--not-measured'], T.light['--not-measured-wash'], T.light['--not-measured-stroke']]).toEqual([
      '#5e6e7c',
      '#f0f3f5',
      '#7d8c99',
    ])
    expect([T.dark['--not-measured'], T.dark['--not-measured-wash'], T.dark['--not-measured-stroke']]).toEqual([
      '#8fa0ae',
      '#1a242e',
      '#6b7b88',
    ])
    for (const mode of MODES) expect(T[mode]['--control-edge']).toBe(T[mode]['--not-measured-stroke'])
  })

  it('sev-info is neutral slate (never petrol, never a verdict colour), with its own wash', () => {
    for (const mode of MODES) {
      expect(T[mode]['--sev-info']).toBe(T[mode]['--ink-slate'])
      expect(T[mode]['--sev-info']).not.toBe(T[mode]['--petrol'])
    }
    expect(T.light['--sev-info-wash']).toBe('#edf1f4')
    expect(T.dark['--sev-info-wash']).toBe('#1b2631')
  })

  it('D4: chart-1 is the neutral ink-slate, not petrol; chart-5 is the second neutral', () => {
    for (const mode of MODES) {
      expect(T[mode]['--chart-1']).toBe(T[mode]['--ink-slate'])
      expect(T[mode]['--chart-1']).not.toBe(T[mode]['--petrol'])
      expect(T[mode]['--chart-5']).toBe(T[mode]['--chart-neutral-2'])
    }
    expect([T.light['--chart-neutral-2'], T.dark['--chart-neutral-2']]).toEqual(['#7d8c99', '#6b7b88'])
    expect([T.light['--chart-grid'], T.dark['--chart-grid']]).toEqual(['#e6ebee', '#1f2a35'])
  })

  it('petrol is never a status, a series or a severity', () => {
    const notPetrol = ['--chart-1', '--chart-2', '--chart-3', '--chart-4', '--chart-5', '--progress-running', '--sev-info', '--unread-dot']
    for (const mode of MODES) {
      for (const name of notPetrol) {
        expect([T[mode]['--petrol'], T[mode]['--petrol-fill']], `${mode} ${name}`).not.toContain(T[mode][name])
      }
    }
  })

  it('D3: a selected chip is pale petrol with petrol text and a 1 px petrol edge', () => {
    for (const mode of MODES) {
      expect(T[mode]['--chip-selected-bg']).toBe(T[mode]['--petrol-wash'])
      expect(T[mode]['--chip-selected-fg']).toBe(T[mode]['--petrol'])
      expect(T[mode]['--chip-selected-edge']).toBe(T[mode]['--petrol'])
    }
  })

  it('RT11: panel-raised is white in light and #1b2632 in dark; the unread dot is ink', () => {
    expect([T.light['--panel-raised'], T.dark['--panel-raised']]).toEqual(['#ffffff', '#1b2632'])
    for (const mode of MODES) expect(T[mode]['--unread-dot']).toBe(T[mode]['--ink'])
  })

  it('green (allow) is bound only to verdict and status tokens', () => {
    const allowed = new Set([
      '--verdict-allow',
      '--verdict-allow-fill',
      '--verdict-allow-wash',
      '--success',
      '--progress-done',
      '--chart-3',
    ])
    for (const mode of MODES) {
      const greens = new Set([T[mode]['--verdict-allow'], T[mode]['--verdict-allow-fill'], T[mode]['--verdict-allow-wash']])
      const bound = Object.entries(T[mode])
        .filter(([, v]) => greens.has(v))
        .map(([k]) => k)
        .filter((k) => !allowed.has(k))
      expect(bound, mode).toEqual([])
    }
  })

  it('the Tailwind theme exposes the new tokens as colours', () => {
    const css = readIndexCss()
    const theme = flatRules(css).find((r) => r.selector === '@theme inline')
    expect(theme, '@theme inline block').toBeTruthy()
    for (const name of [
      'panel-raised',
      'control-edge',
      'sev-info',
      'sev-info-wash',
      'not-measured',
      'not-measured-wash',
      'not-measured-stroke',
      'unread-dot',
      'chart-neutral-2',
      'chart-grid',
    ]) {
      expect(theme.body, name).toContain(`--color-${name}: var(--${name});`)
    }
  })
})

describe('W8 §2.3 item 2: a solid focus ring (2 px, offset 2 px), never the 50 % ring', () => {
  const css = readIndexCss()

  it('index.css draws :focus-visible with a solid 2 px --ring at a 2 px offset', () => {
    const rule = flatRules(css).find((r) => r.selector === ':focus-visible')
    expect(rule, ':focus-visible rule').toBeTruthy()
    expect(rule.body.replace(/\s+/g, ' ')).toContain('outline: 2px solid var(--ring)')
    expect(rule.body.replace(/\s+/g, ' ')).toContain('outline-offset: 2px')
  })

  it('no faded ring remains in index.css or components/ui', () => {
    expect(css).not.toMatch(/outline-ring\/\d+/)
    const uiDir = fileURLToPath(new URL('./components/ui/', import.meta.url))
    for (const name of readdirSync(uiDir)) {
      if (!name.endsWith('.jsx')) continue
      const src = readFileSync(join(uiDir, name), 'utf8')
      expect(src, name).not.toMatch(/ring-ring\/\d+/)
    }
  })
})

describe('Arabic (RTL) uses the same tokens', () => {
  it('no rule keyed on direction or language sets a custom property', () => {
    const offenders = flatRules(readIndexCss())
      .filter((r) => /dir=|:dir\(|:lang\(|\[lang/.test(r.selector))
      .filter((r) => /(^|;)\s*--[\w-]+\s*:/.test(r.body))
      .map((r) => r.selector)
    expect(offenders).toEqual([])
  })
})

/** White or on-fill text sits only on a "-fill" background (never on a verdict or petrol text colour). */
describe('on-fill text only on fill backgrounds (allow-fill, block-fill, petrol-fill)', () => {
  const SRC = fileURLToPath(new URL('./', import.meta.url))
  const FILL_BG =
    /\bbg-(petrol-fill|allow-fill|block-fill|safe-fill|primary|destructive|toast)\b|bg-\[var\(--(petrol-fill|verdict-allow-fill|verdict-block-fill|verdict-safe-fill|toast-bg|ink-fixed)/
  const ON_FILL = /text-\[var\(--on-fill\)\]|\btext-white\b|\btext-primary-foreground\b/
  const ANY_BG = /(^|\s)(?:[\w-]+:)*bg-(?!clip|none|transparent|gradient|linear)[\w[\]()-]+/

  function* files(dir) {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name)
      if (statSync(p).isDirectory()) yield* files(p)
      else if (/\.(jsx|js)$/.test(name) && !/\.test\./.test(name)) yield p
    }
  }

  it('every class string that pairs on-fill text with a background uses a fill', () => {
    const bad = []
    for (const file of files(SRC)) {
      const src = readFileSync(file, 'utf8')
      for (const m of src.matchAll(/(['"`])((?:(?!\1)[^\n])*)\1/g)) {
        const cls = m[2]
        if (!ON_FILL.test(cls) || !ANY_BG.test(cls)) continue
        if (!FILL_BG.test(cls)) bad.push(`${file.slice(SRC.length)}: ${cls}`)
      }
    }
    expect(bad).toEqual([])
  })
})
