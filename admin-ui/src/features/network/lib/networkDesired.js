/**
 * Helpers for appliance dual-NIC desired document (Phase 3 wizard).
 */

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/

/** @param {string} value */
export function isValidIpv4(value) {
  const s = String(value || '').trim()
  if (!IPV4_RE.test(s)) return false
  return s.split('.').every((oct) => {
    const n = Number.parseInt(oct, 10)
    return Number.isInteger(n) && n >= 0 && n <= 255
  })
}

/** @param {string|number} value */
export function isValidPrefix(value) {
  const n = Number.parseInt(String(value), 10)
  return Number.isInteger(n) && n >= 1 && n <= 32
}

/**
 * @param {Record<string, unknown>} iface Host interface snapshot from GET /admin/network/interface.
 * @param {{ management_address?: string | null }} [isolation] Live role snapshot.
 * @returns {import('./networkDesired.js').MgmtFormState}
 */
export function mgmtFromInterface(iface, isolation) {
  if (!iface) {
    return {
      interface: '',
      dhcp4: false,
      address: isolation?.management_address || '',
      prefix_length: 24,
      gateway: '',
      dns: '',
    }
  }
  const roleAddr = isolation?.management_address
  return {
    interface: iface.interface || '',
    dhcp4: Boolean(iface.dhcp4),
    address: roleAddr || iface.ipv4?.address || '',
    prefix_length: iface.ipv4?.prefix_length ?? 24,
    gateway: iface.ipv4?.gateway ?? '',
    dns: '',
  }
}

/**
 * @typedef {{ interface: string, dhcp4: boolean, address: string, prefix_length: number, gateway: string, dns: string }} MgmtFormState
 * @typedef {{ enabled: boolean, interface: string, dhcp4: boolean, address: string, prefix_length: number, route_to: string, route_via: string }} DataFormState
 */

/** @returns {DataFormState} */
export function defaultDataForm() {
  return {
    enabled: false,
    interface: '',
    dhcp4: false,
    address: '',
    prefix_length: 24,
    route_to: '',
    route_via: '',
  }
}

/** @typedef {'isolated' | 'linked'} PlaneIsolationMode */

/**
 * Isolated needs two distinct NICs. Returns an error string or empty.
 * @param {string} mgmtIf
 * @param {DataFormState} data
 * @param {PlaneIsolationMode} mode
 */
export function isolationError(mgmtIf, data, mode) {
  if (mode !== 'isolated') return ''
  if (!data.enabled || !String(data.interface || '').trim()) {
    return 'Isolated requires a distinct data interface.'
  }
  if (String(data.interface).trim() === String(mgmtIf || '').trim()) {
    return 'Isolated requires distinct management and data interfaces.'
  }
  return ''
}

/**
 * @param {MgmtFormState} mgmt
 * @param {DataFormState} data
 * @returns {{ ok: true, payload: Record<string, unknown> } | { ok: false, error: string }}
 */
export function buildDesiredPayload(mgmt, data, planeIsolation = 'linked') {
  const mgmtIf = mgmt.interface.trim()
  if (!mgmtIf) return { ok: false, error: 'Select a management interface.' }
  const mode = planeIsolation === 'isolated' ? 'isolated' : 'linked'
  const isoErr = isolationError(mgmtIf, data, mode)
  if (isoErr) return { ok: false, error: isoErr }

  const payload = {
    schema_version: 2,
    plane_isolation: mode,
    management: {
      interface: mgmtIf,
      dhcp4: mgmt.dhcp4,
      dns: mgmt.dns
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean),
    },
  }

  if (!mgmt.dhcp4) {
    if (!isValidIpv4(mgmt.address)) return { ok: false, error: 'Management IPv4 address is invalid.' }
    if (!isValidPrefix(mgmt.prefix_length)) return { ok: false, error: 'Management prefix length must be 1–32.' }
    if (!isValidIpv4(mgmt.gateway)) return { ok: false, error: 'Management gateway is required for static config.' }
    payload.management.ipv4 = {
      address: mgmt.address.trim(),
      prefix_length: Number.parseInt(String(mgmt.prefix_length), 10),
      gateway: mgmt.gateway.trim(),
    }
  }

  if (data.enabled) {
    const dataIf = data.interface.trim()
    if (!dataIf) return { ok: false, error: 'Select a data interface or disable the data NIC.' }
    if (dataIf === mgmtIf) return { ok: false, error: 'Management and data must use distinct interfaces.' }

    const dataBlock = {
      enabled: true,
      interface: dataIf,
      dhcp4: data.dhcp4,
      routes: [],
    }

    if (!data.dhcp4) {
      if (!isValidIpv4(data.address)) return { ok: false, error: 'Data IPv4 address is invalid.' }
      if (!isValidPrefix(data.prefix_length)) return { ok: false, error: 'Data prefix length must be 1–32.' }
      dataBlock.ipv4 = {
        address: data.address.trim(),
        prefix_length: Number.parseInt(String(data.prefix_length), 10),
      }
    }

    const routeTo = data.route_to.trim()
    const routeVia = data.route_via.trim()
    if (routeTo && routeVia) {
      if (!isValidIpv4(routeVia)) return { ok: false, error: 'Data route gateway (via) must be a valid IPv4 address.' }
      dataBlock.routes = [{ to: routeTo, via: routeVia }]
    }

    payload.data = dataBlock
  }

  return { ok: true, payload }
}

/**
 * Seconds remaining in an active netplan try trial.
 * @param {{ trial_started_at?: string | null, trial_timeout_seconds?: number | null }} status
 * @param {number} [nowMs]
 * @returns {number | null} null when inputs are insufficient
 */
export function trialSecondsRemaining(status, nowMs = Date.now()) {
  const started = status?.trial_started_at
  const timeout = status?.trial_timeout_seconds
  if (!started || timeout == null) return null
  const startedMs = Date.parse(started)
  if (Number.isNaN(startedMs)) return null
  return Math.max(0, Math.ceil(timeout - (nowMs - startedMs) / 1000))
}
