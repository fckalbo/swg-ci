import fs from 'node:fs'
import path from 'node:path'

const root = path.join(import.meta.dirname, '../src/features/system')
const keys = new Set()

function walk(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) walk(p)
    else if (/\.(jsx|js|tsx|ts)$/.test(ent.name)) {
      const text = fs.readFileSync(p, 'utf8')
      for (const m of text.matchAll(/\bt\(\s*['"`]([^'"`]+)['"`]/g)) keys.add(m[1])
      for (const m of text.matchAll(/\bt\(\s*`([^`]+)`/g)) keys.add(m[1].split('${')[0].replace(/\.$/, ''))
    }
  }
}

walk(root)
console.log([...keys].sort().join('\n'))
