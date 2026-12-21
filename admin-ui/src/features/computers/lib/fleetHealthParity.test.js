import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { fleetHealthCounts, isAgentRefusing, pathStatus, refusedOrders, sortProblemsFirst } from './fleetHealth.js'
import { channelErrorCodes, unsupportedOsCodes } from './unsupportedOs.js'

/**
 * Parity with the server (sidecar/app/pilot/fleet_health.py, test_hunt_p2_fleet_health_parity.py):
 * both read this one fixture. The console's row chips and the server's tiles, filter and order must
 * give the same answers, and both must classify the ack's refused codes the same way.
 */
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../../..')
const FIXTURE = JSON.parse(readFileSync(join(REPO_ROOT, 'tests/fixtures/fleet-health/parity.json'), 'utf8'))

function consoleClass(code) {
  const asRow = { telemetry: { refused: [code] } }
  const unsupported = unsupportedOsCodes(asRow).includes(code)
  const error = channelErrorCodes(asRow).includes(code)
  const refused = refusedOrders({ refused: [code] }).includes(code)
  // Exactly one class per code.
  expect([unsupported, error, refused].filter(Boolean), JSON.stringify(code)).toHaveLength(1)
  return unsupported ? 'unsupported' : error ? 'error' : 'refusal'
}

describe('fleet health parity fixture: refused code classes', () => {
  it('has every class and the Go agent codes', () => {
    const classes = new Set(FIXTURE.codes.map((c) => c.class))
    expect([...classes].sort()).toEqual(['error', 'refusal', 'unsupported'])
    expect(FIXTURE.codes.length).toBeGreaterThan(50)
  })

  it.each(FIXTURE.codes.map((c) => [JSON.stringify(c.code), c]))('%s', (_name, c) => {
    expect(consoleClass(c.code)).toBe(c.class)
  })
})

describe('fleet health parity fixture: a mixed fleet', () => {
  const now = Date.parse(FIXTURE.fleet.now)
  const rows = FIXTURE.fleet.rows

  it.each(rows.map((r) => [r.hostname, r]))('%s chip', (_host, row) => {
    expect(pathStatus(row, now)).toBe(row.expected_path_status)
  })

  it('tile counts match the server fixture', () => {
    const c = fleetHealthCounts(rows, now)
    expect({
      total: c.total,
      onPath: c.onPath,
      silent: c.silent.length,
      offPath: c.offPath.length,
      controlUnreachable: c.controlUnreachable.length,
      oldCert: c.oldCert.length,
      agentRefusing: c.agentRefusing.length,
    }).toEqual(FIXTURE.fleet.counts)
    expect(rows.filter((r) => isAgentRefusing(r)).map((r) => r.hostname)).toEqual(FIXTURE.fleet.agentRefusing)
  })

  it('problems-first order matches the server fixture', () => {
    expect(sortProblemsFirst(rows, now).map((r) => r.hostname)).toEqual(FIXTURE.fleet.problems_first)
  })
})
