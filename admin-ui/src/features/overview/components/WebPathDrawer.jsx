import { useTranslation } from 'react-i18next'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { GATEWAY_IDS } from '@/app/gatewaySync.js'

const GATEWAY_NAME_KEYS = {
  haproxy: 'webPath.gatewayNameHa',
  envoy_a: 'webPath.gatewayNameEnvoyA',
  envoy_b: 'webPath.gatewayNameEnvoyB',
}

/**
 * @param {{ open: boolean, onClose: () => void, components?: { id?: string, status?: string, detail?: string }[] | null }} props
 */
export function WebPathDrawer({ open, onClose, components }) {
  const { t } = useTranslation('overview')
  // The health payload can be missing, null or hold junk rows: never crash the overview on it.
  const list = Array.isArray(components) ? components.filter((c) => c && typeof c === 'object') : []
  const gateways = GATEWAY_IDS.map((id) => {
    const row = list.find((c) => String(c.id) === id || String(c.id) === id.replace(/-/g, '_'))
    const nameKey = GATEWAY_NAME_KEYS[id] || 'webPath.gatewayNameUnknown'
    return { id, row, name: t(nameKey) }
  })

  return (
    <Drawer open={open} title={t('webPath.drawerTitle')} onClose={onClose}>
      <p className="mb-4 text-sm text-ink-slate">{t('webPath.drawerHint')}</p>
      <ul className="flex flex-col gap-3">
        {gateways.map(({ id, row, name }) => (
          <li key={id} className="rounded-lg border border-seam bg-panel-sunk p-3">
            <div className="flex items-center justify-between gap-2">
              <GatewayName plain={name} code={id} />
              <span className="text-xs font-semibold text-ink-slate">
                {row?.status === 'healthy'
                  ? t('webPath.nodeHealthy')
                  : row?.status === 'unhealthy'
                    ? t('webPath.nodeUnhealthy')
                    : t('webPath.nodeUnknown')}
              </span>
            </div>
            {row?.detail ? <p className="mt-1 text-xs text-ink-slate">{row.detail}</p> : null}
            <ul className="mt-2 space-y-1 text-xs text-ink-slate">
              <li>{t('webPath.trafficShareUnavailable')}</li>
              <li>{t('webPath.sharedAddressUnavailable')}</li>
              <li>{t('webPath.lastFailoverUnavailable')}</li>
            </ul>
          </li>
        ))}
      </ul>
    </Drawer>
  )
}

/** @param {{ plain: string, code: string }} props */
function GatewayName({ plain, code }) {
  return (
    <span className="min-w-0">
      <span className="text-sm font-semibold text-ink">{plain}</span>
      <span className="ms-2 font-mono text-xs text-ink-faint">{code}</span>
    </span>
  )
}
