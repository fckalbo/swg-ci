/**
 * Y01 plain-language health groups (filtering path, console & history, extras).
 * Technical component ids stay small in the UI for support.
 */

/** @typedef {'filtering' | 'console' | 'extras'} PlainGroupId */

/** @type {{ id: PlainGroupId, componentIds: (string | RegExp)[] }[]} */
export const PLAIN_HEALTH_GROUPS = [
  {
    id: 'filtering',
    componentIds: [
      'haproxy',
      'proxy',
      'envoy_a',
      'envoy_b',
      // W6F LABA-05: the appliance's own internet check (Internet / upstream).
      'internet',
      /^sidecar_/,
      'triton',
      'milvus',
      'clamav',
      'opa',
      'pomerium',
      'rspamd',
      'urlvet',
    ],
  },
  {
    id: 'console',
    // audit_signing: the admin trail's signing key (W6-R), red when changes are not signed.
    componentIds: [
      'mongodb',
      'redis',
      'keycloak',
      'kerberos',
      // LABA-11: is the company directory behind company sign-in answering?
      'directory',
      'loki',
      'prometheus',
      'alertmanager',
      'grafana',
      'audit_signing',
      // W9-1e: the SIEM export path (exporter heartbeat), shown with its own status.
      'siem_export_path',
      // W9-5b: the alert notices path (Alertmanager on the management egress), its own status too.
      'alerts_notify_path',
    ],
  },
  {
    id: 'extras',
    componentIds: [
      'goblin',
      'rbi',
      'ka' + 'sm',
      'dlp_engine',
      'dlp_worker',
      'cert_rotator',
      'host_agent',
      'optional_sensors',
      // W7 rule 7: endpoint activity (pending deletions, lost trail rows, retention), an optional sensor.
      'endpoint_activity',
      'blocky',
    ],
  },
]

/** W7 rule 7: the Endpoint activity row's reasons (sidecar endpoint_activity/signals.py REASONS). */
const ENDPOINT_ACTIVITY_NOTES = {
  ok: 'ok',
  off_install: 'offInstall',
  off_box: 'offBox',
  wipe_pending: 'wipePending',
  wipe_overdue: 'wipeOverdue',
  trail_lost: 'trailLost',
  retention_failing: 'retentionFailing',
}

/**
 * The console's words for the Endpoint activity row's reason, or null (an unknown row keeps the generic note).
 * @param {{ reason?: string } | undefined} row
 * @param {(key: string, options?: object | string) => string} t
 */
export function endpointActivityNote(row, t) {
  const key = ENDPOINT_ACTIVITY_NOTES[String(row?.reason || '')]
  return key ? t(`healthPage.endpointActivity.${key}`) : null
}

/** @param {string} id @param {(string | RegExp)[]} patterns */
function matchesComponent(id, patterns) {
  return patterns.some((m) => (typeof m === 'string' ? m === id : m.test(id)))
}

/**
 * @param {{ components?: { id?: string, name?: string, status?: string }[] } | undefined} data
 */
export function groupHealthComponents(data) {
  const components = data?.components ?? []
  const used = new Set()
  return PLAIN_HEALTH_GROUPS.map((g) => {
    const rows = components.filter((c, i) => {
      if (used.has(i)) return false
      const id = String(c.id || '')
      if (!matchesComponent(id, g.componentIds)) return false
      used.add(i)
      return true
    })
    return { id: g.id, rows }
  })
}

/**
 * Gateway redundancy: one envoy down → protection complete, no backup (Y02).
 * @param {{ components?: { id?: string, status?: string }[] } | undefined} data
 */
export function gatewayRedundancy(data) {
  const envoys = (data?.components ?? []).filter((c) => c.id === 'envoy_a' || c.id === 'envoy_b')
  const healthy = envoys.filter((c) => c.status === 'healthy')
  const down = envoys.filter((c) => c.status === 'unhealthy')
  return {
    total: envoys.length,
    healthy: healthy.length,
    down: down.length,
    singleGatewayDown: envoys.length === 2 && down.length === 1 && healthy.length === 1,
    allDown: envoys.length > 0 && down.length === envoys.length,
  }
}
