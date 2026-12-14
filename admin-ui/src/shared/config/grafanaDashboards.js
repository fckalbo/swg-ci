/**
 * Grafana “solo” panel embeds. Requires anonymous embedding or auth (see README).
 * @see https://grafana.com/docs/grafana/latest/dashboards/share-dashboards-panels/
 */
export const GRAFANA_EMBED_DASHBOARDS = [
  { id: 'ai-swg-overview', label: 'AI AMASTAN Overview', uid: 'ai-swg-overview', panelId: 1 },
  { id: 'ai-performance', label: 'AI Performance', uid: 'ai-performance', panelId: 1 },
  { id: 'infrastructure', label: 'Infrastructure', uid: 'swg-infrastructure', panelId: 1 },
  { id: 'ha-status', label: 'HA Status', uid: 'swg-ha-status', panelId: 1 },
]

/** Executive Overview KPI panels for Dashboard / Health embeds (solo panel URLs). */
export const GRAFANA_EXECUTIVE_PANELS = [
  { id: 'exec-requests', label: 'Classify RPS', uid: 'swg-executive-overview', panelId: 1 },
  { id: 'exec-block', label: 'Block rate', uid: 'swg-executive-overview', panelId: 2 },
  { id: 'exec-rbi', label: 'RBI rate', uid: 'swg-executive-overview', panelId: 3 },
  { id: 'exec-latency', label: 'P50 classify latency', uid: 'swg-executive-overview', panelId: 4 },
]

export function buildGrafanaSoloPanelUrl(uid, panelId = 1) {
  const base = (import.meta.env.VITE_GRAFANA_BASE_URL || '/grafana').replace(/\/$/, '')
  const override = (import.meta.env.VITE_GRAFANA_IFRAME_URL || '').trim()
  if (override) return override
  const slug = uid
  // dark + kiosk: matches admin UI; light theme on an empty timeseries looks like a “blank white box” in an iframe.
  return `${base}/d-solo/${uid}/${slug}?orgId=1&panelId=${panelId}&theme=dark&kiosk`
}
