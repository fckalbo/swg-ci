/**
 * W4-HONEST-UI R4: PAC export removed from Admin UI.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const SRC = join(dirname(fileURLToPath(import.meta.url)), '../..', '..')

function walk(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const full = join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) walk(full, acc)
    else if (/\.(jsx?|tsx?)$/.test(name) && !name.includes('.test.')) acc.push(full)
  }
  return acc
}

describe('R4 no PAC export path (W4-HONEST-UI)', () => {
  it('does not ship buildClientGatewayPac or PAC download helpers', () => {
    expect(existsSync(join(dirname(fileURLToPath(import.meta.url)), 'clientGatewayPac.js'))).toBe(false)
    const hits = []
    for (const file of walk(SRC)) {
      const text = readFileSync(file, 'utf8')
      if (/buildClientGatewayPac|application\/x-ns-proxy-autoconfig|\.pac['"`]|downloadPac|ai-swg-client\.pac/i.test(text)) {
        hits.push(file.replace(SRC + '/', ''))
      }
    }
    expect(hits, hits.join(', ')).toEqual([])
  })
})
