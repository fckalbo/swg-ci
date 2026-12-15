import { useId, useState } from 'react'
import { ServerIcon, TriangleAlertIcon } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useEdition } from '@/app/EditionContext.jsx'
import { useSystemHealth } from '@/features/overview/api/useSystemHealth.js'
import { formatCheckedAgo, gatewaySyncState, webPathOtherParts } from '@/app/gatewaySync.js'

/**
 * Honest gateway line for the top bar and the rail footer.
 * Counts gateway copies only (D-1); the entry point is listed in the popover.
 * W4-OBS: also shows "Policy applied n of m" next to gateways up (never merged).
 * @param {{ variant?: 'bar' | 'rail' }} props
 */
export default function GatewaySyncStatus({ variant = 'bar' }) {
  const { t, i18n } = useTranslation()
  const { data: edition } = useEdition()
  const query = useSystemHealth()
  const host = typeof window !== 'undefined' && window.location.hostname ? window.location.hostname : t('shell.appliance')
  const state = gatewaySyncState(query.data?.components, { layout: edition?.layout })
  const others = webPathOtherParts(query.data?.components)
  const when = formatCheckedAgo(query.dataUpdatedAt, i18n.language)
  const popoverId = useId()
  const [open, setOpen] = useState(false)
  const policyApplied = query.data?.policy_applied
  const appliedCount = Number(policyApplied?.applied_count ?? 0)
  const appliedTotal = Number(policyApplied?.total ?? 0)
  const hasApplied = appliedTotal > 0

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
            {hasApplied ? (
              <span>
                {' '}
                · {t('shell.policyApplied')} {t('shell.policyAppliedOf', { applied: appliedCount, total: appliedTotal })}
              </span>
            ) : null}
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

  const healthy = state.state === 'sync'
  const label = state.entryPointDown
    ? t('shell.entryPointDown')
    : healthy
      ? t('shell.gatewaysHealthy', { up: state.up, total: state.total })
      : t('shell.gatewayAttention', { up: state.up, total: state.total })

  const appliedLabel = hasApplied
    ? ` · ${t('shell.policyApplied')} ${t('shell.policyAppliedOf', { applied: appliedCount, total: appliedTotal })}`
    : ''

  return (
    <span className="relative hidden lg:inline-flex">
      <button
        type="button"
        className={`inline-flex items-center gap-1.5 text-xs ${healthy && !state.entryPointDown ? 'text-ink-slate' : 'text-safe'}`}
        aria-expanded={open}
        aria-controls={popoverId}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') setOpen(false)
        }}
      >
        {healthy && !state.entryPointDown ? (
          <ServerIcon className="size-3.5 shrink-0 text-allow" aria-hidden />
        ) : (
          <TriangleAlertIcon className="size-3.5 shrink-0 text-safe" aria-hidden />
        )}
        <span>
          {label}
          {healthy && !state.entryPointDown
            ? ` · ${t('shell.gatewayBarOf', { up: state.up, total: state.total })}`
            : null}
          {!healthy && !state.entryPointDown
            ? ` · ${t('shell.gatewayBarOfUp', { up: state.up, total: state.total })}`
            : null}
          {appliedLabel}
        </span>
      </button>
      {open ? (
        <div
          id={popoverId}
          role="dialog"
          aria-label={t('shell.gatewayCountTitle')}
          className="absolute end-0 top-full z-40 mt-2 w-80 rounded-lg border border-seam bg-panel p-3 text-left shadow-md"
        >
          <p className="text-sm font-semibold text-ink">{t('shell.gatewayCountTitle')}</p>
          <p className="mt-1 text-xs text-ink-slate">{t('shell.gatewayCountBody', { when: when || t('shell.checkedJustNow') })}</p>
          <ul className="mt-2 space-y-1 text-xs text-ink">
            {(query.data?.components || [])
              .filter((c) => c && (String(c.id).startsWith('envoy_') || c.id === 'haproxy') && !['not_configured', 'not_in_edition'].includes(String(c.status || '')))
              .map((c) => (
                <li key={c.id} className="flex justify-between gap-2">
                  <span>
                    {c.id === 'haproxy' ? t('shell.entryPoint') : t('shell.gatewayCopy', { id: String(c.id).replace('envoy_', '').toUpperCase() })}
                    <span className="ms-1 font-mono text-ink-faint">{c.id}</span>
                  </span>
                  <span>{c.status === 'healthy' ? t('shell.partUp') : t('shell.partDown')}</span>
                </li>
              ))}
          </ul>
          {hasApplied ? (
            <div className="mt-3 border-t border-seam pt-2">
              <p className="text-sm font-semibold text-ink">{t('shell.policyAppliedTitle')}</p>
              <p className="mt-1 text-xs text-ink-slate">{t('shell.policyAppliedBody')}</p>
              <ul className="mt-2 space-y-1 text-xs text-ink">
                {(policyApplied?.gateways || []).map((g) => (
                  <li key={g.id} className="flex justify-between gap-2">
                    <span className="font-mono text-ink-faint">{g.id}</span>
                    <span>
                      {g.state === 'applied'
                        ? t('shell.policyStateApplied')
                        : g.state === 'behind'
                          ? t('shell.policyStateBehind')
                          : t('shell.policyStateNotKnown')}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {others.length ? null : null}
          <Link to="/health" className="mt-2 inline-block text-xs font-medium text-ink underline" onClick={() => setOpen(false)}>
            {t('shell.openHealth')}
          </Link>
        </div>
      ) : null}
    </span>
  )
}
