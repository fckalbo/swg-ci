import { RefreshCwIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useEdition } from '@/app/EditionContext.jsx'
import { useSystemHealth } from '@/features/overview/api/useSystemHealth.js'
import { formatCheckedAgo, gatewaySyncState } from '@/app/gatewaySync.js'

/**
 * Honest gateway line for the top bar and the rail footer.
 * Uses the existing system-health probes (HAProxy and Envoy hops that exist on this layout).
 * @param {{ variant?: 'bar' | 'rail' }} props
 */
export default function GatewaySyncStatus({ variant = 'bar' }) {
  const { t, i18n } = useTranslation()
  const { data: edition } = useEdition()
  const query = useSystemHealth()
  const host = typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : t('shell.appliance')
  const state = gatewaySyncState(query.data?.components, { layout: edition?.layout })
  const when = formatCheckedAgo(query.dataUpdatedAt, i18n.language)

  if (variant === 'rail') {
    const line = query.isPending
      ? t('shell.gatewayChecking')
      : query.isError || state.state === 'unknown'
        ? t('shell.gatewayUnavailable')
        : t('shell.gatewaysUp', { up: state.up, total: state.total })
    const dot = state.state === 'sync' ? 'bg-allow' : state.state === 'attention' ? 'bg-safe' : 'bg-ink-faint'
    const nodes = query.isPending || query.isError || state.state === 'unknown'
      ? line
      : t('shell.nodesUp', { up: state.up, total: state.total })
    return (
      <div className="px-3 pb-3">
        <p className="flex items-center gap-2 rounded-lg border border-seam bg-panel px-3 py-2 text-xs text-ink-slate">
          <span className={`size-2 shrink-0 rounded-full ${dot}`} aria-hidden />
          <span className="min-w-0 truncate">
            <span className="text-ink">{host}</span>
            <span> · {nodes}</span>
          </span>
        </p>
      </div>
    )
  }

  if (query.isPending) {
    return <span className="hidden items-center gap-1.5 text-xs text-ink-slate lg:inline-flex">{t('shell.gatewayChecking')}</span>
  }
  if (query.isError || state.state === 'unknown') {
    return <span className="hidden items-center gap-1.5 text-xs text-ink-slate lg:inline-flex">{t('shell.gatewayUnavailable')}</span>
  }
  const synced = state.state === 'sync'
  return (
    <span className={`hidden items-center gap-1.5 text-xs lg:inline-flex ${synced ? 'text-ink-slate' : 'text-safe'}`}>
      <RefreshCwIcon className={`size-3.5 shrink-0 ${synced ? 'text-allow' : 'text-safe'}`} aria-hidden />
      <span>{synced ? t('shell.gatewaysInSync') : t('shell.gatewayAttention')}</span>
      {synced && when ? <span className="text-ink-faint">· {when}</span> : null}
    </span>
  )
}
