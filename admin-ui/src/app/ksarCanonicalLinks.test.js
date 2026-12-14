import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..')

const SKIP_DIR = new Set(['dev', 'node_modules'])
const SKIP_FILE = /(redirects|Redirect|routeCoverage|\.test\.)/

const STALE = [
  ['/onboarding', /to=["'`]\/onboarding|navigate\(['"`]\/onboarding/],
  ['/traffic', /to=["'`]\/traffic|navigate\(['"`]\/traffic/],
  ['/endpoints (UI)', /to=["'`]\/endpoints|navigate\(['"`]\/endpoints/],
  ['billing query', /settings\?view=billing/],
  ['/notifications (UI)', /to=["'`]\/notifications['"`]|navigate\(['"`]\/notifications/],
  ['/administration/users', /to=["'`]\/administration\/users|navigate\(['"`]\/administration/],
]

function walk(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIR.has(name) || name.startsWith('.')) continue
    const full = join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) walk(full, acc)
    else if (/\.(jsx?|tsx?)$/.test(name) && !SKIP_FILE.test(name)) acc.push(full)
  }
  return acc
}

describe('Ksar in-app links use the new routes', () => {
  const files = walk(join(SRC, 'features')).concat(walk(join(SRC, 'components')), walk(join(SRC, 'pages')))

  it('does not point at retired URLs from feature pages', () => {
    /** @type {string[]} */
    const hits = []
    for (const file of files) {
      const text = readFileSync(file, 'utf8')
      for (const [label, re] of STALE) {
        if (re.test(text)) hits.push(`${relative(SRC, file)} still links ${label}`)
      }
    }
    expect(hits, hits.join('\n')).toEqual([])
  })
})
