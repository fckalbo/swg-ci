import { describe, expect, it } from 'vitest'
import {
  GRAFANA_OPERATOR_PATH,
  buildOperatorToolLinks,
  grafanaLokiExploreUrlForCorrelation,
  grafanaOperatorUrl,
  alertmanagerOperatorUrl,
  remoteBrowserOperatorUrl,
  keycloakOperatorUrl,
  prometheusOperatorUrl,
} from './operatorToolLinks.js'

describe('grafanaOperatorUrl', () => {
  it('is same-origin /grafana/ and never leftover :3001', () => {
    expect(grafanaOperatorUrl()).toBe(GRAFANA_OPERATOR_PATH)
    expect(grafanaOperatorUrl()).toBe('/grafana/')
    expect(grafanaOperatorUrl({ grafanaBase: '/grafana' })).toBe('/grafana/')
    expect(grafanaOperatorUrl({ grafanaBase: 'http://192.168.122.78:3001' })).toBe('/grafana/')
    expect(grafanaOperatorUrl()).not.toContain('3001')
  })
})

describe('grafanaLokiExploreUrlForCorrelation', () => {
  it('builds same-origin Explore with DLP containers and correlation_id', () => {
    const url = grafanaLokiExploreUrlForCorrelation('corr-lab-01')
    expect(url.startsWith('/grafana/explore?')).toBe(true)
    expect(url).toContain('orgId=1')
    expect(decodeURIComponent(url)).toContain('swg-dlp-worker')
    expect(decodeURIComponent(url)).toContain('swg-dlp-engine')
    expect(decodeURIComponent(url)).toContain('corr-lab-01')
    expect(url).not.toContain('3001')
    expect(url).not.toContain('192.168.122.79')
  })

  it('returns empty for missing correlation id', () => {
    expect(grafanaLokiExploreUrlForCorrelation('')).toBe('')
    expect(grafanaLokiExploreUrlForCorrelation('   ')).toBe('')
  })
})

describe('keycloak and prometheus use the Admin hostname only', () => {
  it('uses 8090 / 9090 on the given management host', () => {
    expect(keycloakOperatorUrl({ hostname: '192.168.122.78' })).toBe('http://192.168.122.78:8090')
    expect(prometheusOperatorUrl({ hostname: '192.168.122.78' })).toBe('http://192.168.122.78:9090')
    expect(alertmanagerOperatorUrl({ hostname: '192.168.122.78' })).toBe('http://192.168.122.78:9093')
  })

  it('treats empty / localhost as loopback-safe', () => {
    expect(keycloakOperatorUrl({ hostname: '' })).toBe('http://127.0.0.1:8090')
    expect(prometheusOperatorUrl({ hostname: 'localhost' })).toBe('http://localhost:9090')
  })

  it('strips a port from hostname so Admin :8080 is not reused', () => {
    expect(keycloakOperatorUrl({ hostname: 'swg-staging:8080' })).toBe('http://swg-staging:8090')
  })
})

describe('remoteBrowserOperatorUrl is data-plane only', () => {
  it('uses https data :4443 and ignores management host', () => {
    expect(remoteBrowserOperatorUrl({ dataHostname: '192.168.122.79' })).toBe('https://192.168.122.79:4443')
    expect(remoteBrowserOperatorUrl({ dataHostname: '' })).toBe('')
    expect(remoteBrowserOperatorUrl({ dataHostname: '127.0.0.1' })).toBe('')
  })
})

describe('buildOperatorToolLinks', () => {
  it('keeps Grafana/Keycloak/Prometheus on management hostname', () => {
    const links = buildOperatorToolLinks({
      hostname: '192.168.122.78',
      layout: 'ha',
      roles: ['admin'],
      ssoEnabled: true,
      managementHostname: '192.168.122.78',
      alertmanagerPublished: true,
    })
    expect(links.grafana).toBe('/grafana/')
    expect(links.keycloak).toBe('http://192.168.122.78:8090')
    // W9-2 ruling R1: Prometheus :9090 is loopback only on every layout, HA included.
    expect(links.prometheus).toBe('')
    expect(links.alertmanager).toBe('http://192.168.122.78:9093')
    expect(links.remoteBrowser).toBe('')
    expect(links.keycloak).not.toContain('192.168.122.79')
    expect(links.alertmanager).not.toContain('192.168.122.79')
    expect(JSON.stringify(links)).not.toContain(':3001')
  })

  it('adds remote browser only from the data-plane hostname', () => {
    const links = buildOperatorToolLinks({
      hostname: '192.168.122.78',
      dataHostname: '192.168.122.79',
      roles: ['superadmin'],
      ssoEnabled: true,
      managementHostname: '192.168.122.78',
    })
    expect(links.remoteBrowser).toBe('https://192.168.122.79:4443')
    expect(links.grafana).toBe('/grafana/')
    expect(links.keycloak).toBe('http://192.168.122.78:8090')
  })

  it('hides Alertmanager when it is loopback-only (P-j)', () => {
    const links = buildOperatorToolLinks({
      hostname: '192.168.122.78',
      layout: 'lite',
      roles: ['admin'],
      alertmanagerPublished: false,
    })
    expect(links.alertmanager).toBe('')
  })

  it('hides Keycloak unless SSO is on, and builds it from the management address (P-j)', () => {
    expect(
      buildOperatorToolLinks({
        hostname: 'browser.example',
        managementHostname: '10.0.0.5',
        ssoEnabled: false,
        roles: ['admin'],
      }).keycloak,
    ).toBe('')
    expect(
      buildOperatorToolLinks({
        hostname: 'browser.example',
        managementHostname: '10.0.0.5',
        ssoEnabled: true,
        roles: ['admin'],
      }).keycloak,
    ).toBe('http://10.0.0.5:8090')
  })
})

describe('Prometheus link is HA lab only (F-060)', () => {
  it('is hidden on standard and Lite, where Prometheus is loopback only', () => {
    for (const layout of ['standard', 'lite']) {
      const links = buildOperatorToolLinks({
        hostname: '192.168.122.78',
        layout,
        roles: ['admin'],
        ssoEnabled: true,
        managementHostname: '192.168.122.78',
      })
      expect(links.prometheus).toBe('')
      expect(links.grafana).toBe('/grafana/')
      expect(links.keycloak).toBe('http://192.168.122.78:8090')
    }
  })

  it('is hidden when the layout is unknown (edition not loaded yet)', () => {
    expect(buildOperatorToolLinks({ hostname: '192.168.122.78' }).prometheus).toBe('')
    expect(buildOperatorToolLinks({ hostname: '192.168.122.78', layout: 'other' }).prometheus).toBe('')
  })

  it('is hidden on the HA lab layout too (W9-2 ruling R1: :9090 is loopback only)', () => {
    expect(buildOperatorToolLinks({ hostname: '192.168.122.78', layout: 'ha' }).prometheus).toBe('')
  })
})

describe('Grafana link is admin and superadmin only (W1-C fix round 2)', () => {
  it('is shown for admin and superadmin', () => {
    for (const roles of [['admin'], ['superadmin'], ['auditor', 'admin']]) {
      expect(buildOperatorToolLinks({ hostname: '192.168.122.78', roles }).grafana).toBe('/grafana/')
    }
  })

  it('is hidden for auditor, policy editor, no role or unknown roles', () => {
    for (const roles of [['auditor'], ['policy_editor'], ['auditor', 'policy_editor'], [], undefined, null]) {
      const links = buildOperatorToolLinks({
        hostname: '192.168.122.78',
        layout: 'ha',
        roles,
        ssoEnabled: true,
        managementHostname: '192.168.122.78',
      })
      expect(links.grafana).toBe('')
      expect(links.keycloak).toBe('http://192.168.122.78:8090')
    }
  })
})
