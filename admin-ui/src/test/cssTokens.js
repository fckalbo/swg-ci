import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

/**
 * Reads the console colour tokens straight from src/index.css (the file the build ships), so the
 * contrast tests check the real values and not a copy. Light = `:root, .ksar-light`; dark = `.dark,
 * .ksar-dark`, which sits under :root, so a token the dark block does not set keeps its light value.
 */
export const INDEX_CSS_PATH = fileURLToPath(new URL('../index.css', import.meta.url))

export function readIndexCss() {
  return readFileSync(INDEX_CSS_PATH, 'utf8')
}

function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '')
}

/** Every `selector { body }` rule that holds no nested block (at-rule bodies are walked through). */
export function flatRules(css) {
  const out = []
  const re = /([^{}]+)\{([^{}]*)\}/g
  let m
  const text = stripComments(css)
  while ((m = re.exec(text))) {
    // Text before the selector may hold earlier statements (@import …;): keep what follows the last ";".
    const selector = m[1].split(';').pop().trim().replace(/\s+/g, ' ')
    out.push({ selector, body: m[2] })
  }
  return out
}

function declarations(body) {
  /** @type {Record<string, string>} */
  const out = {}
  for (const part of body.split(';')) {
    const i = part.indexOf(':')
    if (i < 0) continue
    const name = part.slice(0, i).trim()
    if (!name.startsWith('--')) continue
    out[name] = part.slice(i + 1).trim()
  }
  return out
}

function block(css, selectorStart) {
  const rule = flatRules(css).find((r) => r.selector.replace(/\s/g, '') === selectorStart.replace(/\s/g, ''))
  if (!rule) throw new Error(`index.css has no "${selectorStart}" block`)
  return declarations(rule.body)
}

/** @returns {{ light: Record<string, string>, dark: Record<string, string> }} raw declarations */
export function tokenBlocks(css = readIndexCss()) {
  const light = block(css, ':root, .ksar-light')
  const dark = { ...light, ...block(css, '.dark, .ksar-dark') }
  return { light, dark }
}

/**
 * Resolve `var(--x)` chains to the final literal value (lower case).
 * @param {Record<string, string>} decls
 * @param {string} name
 */
export function resolveToken(decls, name, seen = new Set()) {
  if (seen.has(name)) throw new Error(`token cycle at ${name}`)
  seen.add(name)
  const raw = decls[name]
  if (raw == null) throw new Error(`token ${name} is not defined`)
  const m = raw.match(/^var\(\s*(--[\w-]+)\s*\)$/)
  if (m) return resolveToken(decls, m[1], seen)
  return raw.toLowerCase()
}

/** @param {'light' | 'dark'} mode */
export function resolvedTokens(mode, css = readIndexCss()) {
  const decls = tokenBlocks(css)[mode]
  /** @type {Record<string, string>} */
  const out = {}
  for (const name of Object.keys(decls).sort()) out[name] = resolveToken(decls, name)
  return out
}

function hexToRgb(hex) {
  const m = /^#([0-9a-f]{6})$/i.exec(hex)
  if (!m) throw new Error(`not a #rrggbb colour: ${hex}`)
  const n = parseInt(m[1], 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

function luminance(hex) {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const c = v / 255
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

/** WCAG 2.x contrast ratio of two #rrggbb colours. */
export function contrast(a, b) {
  const la = luminance(a)
  const lb = luminance(b)
  const [hi, lo] = la > lb ? [la, lb] : [lb, la]
  return (hi + 0.05) / (lo + 0.05)
}
