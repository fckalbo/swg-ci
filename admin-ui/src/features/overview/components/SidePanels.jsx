import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { overviewPanelAccess } from '@/app/overviewPanelAccess.js'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { State } from '@/components/ksar/State.jsx'
import { formatTrafficSource } from '@/shared/lib/trafficSource.js'
import { VerdictBadge } from '@/components/VerdictBadge.jsx'
import { filterManagementFromTopBlocked } from '../lib/topBlockedFilter.js'
import { activityHref } from '@/features/investigate/lib/activityLinks.js'

/**
 * @param {{ when: string }} props
 */
export function BlockTime({ when }) {
  return <span className="text-xs text-ink-faint">{when}</span>
}

/**
 * @param {{
 *   blockedLoading?: boolean,
 *   blockedError?: unknown,
 *   blockedItems?: { domain?: string, count?: number }[],
 *   blocksLoading?: boolean,
 *   blocksError?: unknown,
 *   blockRows?: Record<string, unknown>[],
 *   onRefresh?: () => void,
 * }} props
 */
export function SidePanels({
  blockedLoading,
  blockedError,
  blockedItems,
  blocksLoading,
  blocksError,
  blockRows,
  onRefresh,
}) {
  const { t } = useTranslation('overview')
  const auth = useAuth()
  const { canAuditRead } = auth
  const showActivityLink = canPerform(auth, 'investigate.activityLink')
  // Same rule as the Overview query (server activity_read): never fetch a hidden list or hide a fetched one.
  const showLatest = overviewPanelAccess(auth).latestBlocks
  const showTopBlocked = Boolean(canAuditRead)

  if (!showLatest && !showTopBlocked) {
    return (
      <aside className="flex flex-col gap-4">
        <State kind="locked" title={t('side.lockedTitle')}>
          {t('side.lockedDetail')}
        </State>
      </aside>
    )
  }

  const blocked = showTopBlocked
    ? filterManagementFromTopBlocked(blockedItems ?? [], {
        managementHost: typeof window !== 'undefined' ? window.location.hostname : '',
        managementPort: typeof window !== 'undefined' ? window.location.port : '8080',
      })
    : []

  return (
    <aside className="flex flex-col gap-4">
      {showTopBlocked ? (
        <section className="rounded-lg border border-seam bg-panel">
          <div className="border-b border-seam px-4 py-3">
            <h2 className="text-base font-semibold text-ink">{t('side.blockedTitle')}</h2>
            <p className="text-xs text-ink-slate">{t('side.blockedHint')}</p>
          </div>
          {blockedLoading ? <State kind="skeleton" /> : null}
          {blockedError ? (
            <div className="p-2">
              <State
                kind="error"
                title={t('side.blockedErrorTitle')}
                actionLabel={t('webPath.retry')}
                onAction={onRefresh}
              >
                {t('side.blockedErrorDetail')}
              </State>
            </div>
          ) : null}
          {!blockedLoading && !blockedError && blocked.length === 0 ? (
            <p className="p-4 text-sm text-ink-slate">{t('side.blockedEmpty')}</p>
          ) : null}
          {!blockedError && blocked.length ? (
            <TableFrame label={t('side.blockedTitle')}>
              <TableHead>
                <TableRow>
                  <TableCell header>{t('side.colSite')}</TableCell>
                  <TableCell header className="text-end">
                    {t('side.colBlocks')}
                  </TableCell>
                </TableRow>
              </TableHead>
              <tbody>
                {blocked.map((row) => (
                  <TableRow key={row.domain}>
                    <TableCell host>
                      {showActivityLink && row.domain ? (
                        <Link
                          to={activityHref({ q: row.domain, verdict: 'block' })}
                          className="font-mono text-xs text-petrol hover:underline"
                        >
                          {row.domain}
                        </Link>
                      ) : (
                        <span className="font-mono text-xs">{row.domain}</span>
                      )}
                    </TableCell>
                    <TableCell className="text-end tabular-nums">{row.count}</TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          ) : null}
        </section>
      ) : null}

      {showLatest ? (
        <section className="rounded-lg border border-seam bg-panel">
          <div className="flex items-center justify-between gap-2 border-b border-seam px-4 py-3">
            <div>
              <h2 className="text-base font-semibold text-ink">{t('side.latestTitle')}</h2>
              <p className="text-xs text-ink-slate">{t('side.latestHint')}</p>
            </div>
            {showActivityLink ? (
              <Link to="/activity" className="text-xs font-medium text-petrol hover:underline">
                {t('side.viewAll')}
              </Link>
            ) : null}
          </div>
          {blocksLoading ? <State kind="skeleton" /> : null}
          {blocksError ? (
            <div className="p-2">
              <State kind="error" title={t('side.latestErrorTitle')} actionLabel={t('webPath.retry')} onAction={onRefresh}>
                {t('side.latestErrorDetail')}
              </State>
            </div>
          ) : null}
          {!blocksLoading && !blocksError && (blockRows ?? []).length === 0 ? (
            <p className="p-4 text-sm text-ink-slate">{t('side.latestEmpty')}</p>
          ) : null}
          {!blocksError && (blockRows ?? []).length ? (
            <ul className="divide-y divide-seam px-4 py-2">
              {(blockRows ?? []).slice(0, 8).map((row, idx) => {
                const ts = row.timestamp || row.ts || row.time
                const when = ts ? new Date(ts).toLocaleTimeString() : '—'
                const dest = row.host || row.domain || row.url || '—'
                const user = row.user_id || row.user || '—'
                const source = formatTrafficSource(row.source || row.path)
                return (
                  <li key={`${dest}-${idx}`} className="py-2 text-sm">
                    <BlockTime when={when} />
                    <p className="font-mono text-xs text-ink">{String(dest)}</p>
                    <p className="text-xs text-ink-slate">
                      {user} · {source}
                    </p>
                    {row.verdict ? <VerdictBadge verdict={String(row.verdict)} className="mt-1" /> : null}
                  </li>
                )
              })}
            </ul>
          ) : null}
        </section>
      ) : null}
    </aside>
  )
}
