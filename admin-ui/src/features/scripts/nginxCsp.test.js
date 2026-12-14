import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const conf = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), '../../../nginx.prod.conf'),
  'utf8',
)

describe('nginx.prod.conf CSP', () => {
  it('allows Keycloak management :8090 and does not advertise Grafana :3001', () => {
    expect(conf).toMatch(/connect-src[^"]*\$host:8090/)
    expect(conf).toMatch(/frame-src[^"]*\$host:8090/)
    expect(conf).not.toMatch(/:3001/)
  })
})
