import { afterEach, describe, expect, it, vi } from 'vitest'
import { buildControlPlaneUrl, buildEnrolCommand, buildEnrolmentUrl } from './enrollUrls.js'

/**
 * F-087: on the proof VM the enrolment panel said "enrol against http://127.0.0.1:8010".
 * The Lite image bakes VITE_SWG_DATA_IP=127.0.0.1 (scripts/release/build-images.sh) and the
 * client gateway profile defaults to 127.0.0.1, and both were accepted as the data address.
 */
const LOOPBACKS = ['127.0.0.1', '127.1.2.3', '0.0.0.0', 'localhost', '::1', '[::1]']

describe('enrollUrls: never loopback (F-087)', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it.each(LOOPBACKS)('never offers %s as the enrolment or control address', (lo) => {
    vi.stubEnv('VITE_SWG_DATA_IP', lo)
    const network = {
      desired: { data: { ipv4: { address: lo } } },
      gatewayHost: lo,
      suggestedGatewayHost: lo,
      serverEnrollUrl: `http://${lo}:8010`,
    }
    expect(buildEnrolmentUrl(network)).toBe('')
    expect(buildControlPlaneUrl(network)).toBe('')
  })

  it('the proof VM case: baked 127.0.0.1, placeholder profile, no suggestion -> no address, not loopback', () => {
    vi.stubEnv('VITE_SWG_DATA_IP', '127.0.0.1')
    expect(buildEnrolmentUrl({ gatewayHost: '127.0.0.1', suggestedGatewayHost: null })).toBe('')
  })

  it('uses the data address the appliance reports (SWG_DATA_IP via the agent info)', () => {
    vi.stubEnv('VITE_SWG_DATA_IP', '127.0.0.1')
    expect(buildEnrolmentUrl({ serverEnrollUrl: 'http://10.213.3.15:8010' })).toBe('http://10.213.3.15:8010')
    expect(buildControlPlaneUrl({ serverEnrollUrl: 'http://10.213.3.15:8010' })).toBe('https://10.213.3.15:8443')
  })

  it('uses the suggested data address when the profile is still the placeholder', () => {
    vi.stubEnv('VITE_SWG_DATA_IP', '')
    expect(buildEnrolmentUrl({ gatewayHost: '127.0.0.1', suggestedGatewayHost: '10.213.3.15' })).toBe(
      'http://10.213.3.15:8010',
    )
  })

  it('never offers the management address, even when the appliance reports it', () => {
    vi.stubEnv('VITE_SWG_DATA_IP', '')
    const desired = { management: { ipv4: { address: '10.213.2.15' } } }
    expect(buildEnrolmentUrl({ desired, serverEnrollUrl: 'http://10.213.2.15:8010' })).toBe('')
    expect(buildEnrolmentUrl({ desired, suggestedGatewayHost: '10.213.2.15' })).toBe('')
  })

  it('keeps the enrolment port on HTTP 8010 (frozen baseline) and the control link on HTTPS 8443', () => {
    vi.stubEnv('VITE_SWG_DATA_IP', '')
    const url = buildEnrolmentUrl({ serverEnrollUrl: 'http://10.213.3.15:8010' })
    expect(url.startsWith('http://')).toBe(true)
    expect(url.endsWith(':8010')).toBe(true)
    expect(buildControlPlaneUrl({ suggestedGatewayHost: '10.213.3.15' })).toBe('https://10.213.3.15:8443')
  })
})

describe('buildEnrolCommand: name the program, the code and the data address (F-087)', () => {
  it('is the Enroll-SWG-Agent.bat line from the bundle', () => {
    expect(buildEnrolCommand('K7QF-29XM', 'http://10.213.3.15:8010')).toBe(
      'Enroll-SWG-Agent.bat K7QF-29XM http://10.213.3.15:8010',
    )
  })

  it('is empty without a code or an address', () => {
    expect(buildEnrolCommand('', 'http://10.213.3.15:8010')).toBe('')
    expect(buildEnrolCommand('K7QF', '')).toBe('')
  })
})
