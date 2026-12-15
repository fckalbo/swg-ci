/**
 * W4-HW-d Health disk card: shape the host agent's report (GET /api/dashboard/disk-usage)
 * for display. The appliance's volumes are measured on the host; the card never invents
 * a figure when the report lacks one.
 */

export const DISK_VOLUME_NAMES = ['root', 'var', 'var_log', 'var_log_audit', 'docker', 'data']
export const DISK_CATEGORIES = ['logs', 'activity', 'evidence', 'backups', 'images']

/** Bytes to gigabytes (1024^3) with one decimal; null when unknown. */
export function toGigabytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n < 0) return null
  return Math.round((n / 1024 ** 3) * 10) / 10
}

export function diskUsageView(data) {
  const d = data || {}
  const volumes = (Array.isArray(d.volumes) ? d.volumes : []).map((v) => ({
    name: DISK_VOLUME_NAMES.includes(v?.name) ? v.name : 'other',
    mount: String(v?.mount || ''),
    percent: Number.isFinite(Number(v?.used_percent)) ? Number(v.used_percent) : null,
    usedGb: toGigabytes(v?.used_bytes),
    totalGb: toGigabytes(v?.total_bytes),
    alert: v?.alert === 'warn' || v?.alert === 'crit' ? v.alert : '',
  }))
  const alert = ['warn', 'crit', 'unknown'].includes(d.alert) ? d.alert : ''
  const grow = d.grow && typeof d.grow === 'object' ? d.grow : {}
  return {
    // No volume measured is never a healthy 0%.
    unknown: alert === 'unknown' || volumes.length === 0,
    percent: Number.isFinite(Number(d.used_percent)) ? Number(d.used_percent) : null,
    alert: alert === 'unknown' ? '' : alert,
    alertVolume: String(d.alert_volume || ''),
    volumes,
    categoriesPending: Boolean(d.categories_pending),
    categories: d.by_category && typeof d.by_category === 'object' ? d.by_category : {},
    growRunning: Boolean(grow.running),
    growError: grow.running ? '' : String(grow.error || ''),
    dataDiskMissing: Boolean(d.data_disk_missing),
    growVolume: String(d.grow_volume || 'vg0/docker'),
  }
}
