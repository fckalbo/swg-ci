import { useQuery } from '@tanstack/react-query'
import { DatabaseIcon, SearchXIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { FOCUS_RING, KpiTile } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { api } from '@/shared/lib/api.js'
import AlertDetail from './AlertDetail.jsx'
import { INBOX_KEY, useInboxActions } from './useInbox.js'

const LINK_BTN = cn('inline-flex h-8 items-center rounded-md border border-seam-strong bg-panel px-3 text-sm font-medium text-ink hover:bg-panel-sunk', FOCUS_RING)

/**
 * /alerts?item=<id> (spec §3.7 page mode). Reads that one alert: GET /admin/notifications/inbox/{item_id}
 * (require_role("console"), scoped by notifications/routes.py _item_in_scope), not the list, which is
 * capped at 200 rows. Snoozed and resolved alerts are returned too. The server gives the same 404 for an
 * unknown id and an id outside this role's areas, so the page says both; 503 (available:false) means the
 * alert store cannot be read: unreachable, never "not found".
 *
 * @param {{ itemId: string, onBack: () => void }} props
 */
export default function AlertItemPage({ itemId, onBack }) {
  const { t } = useTranslation()
  const auth = useAuth()
  const canAct = canPerform(auth, 'alerts.acknowledge')
  const actions = useInboxActions()
  const q = useQuery({
    queryKey: [...INBOX_KEY, 'item', itemId],
    queryFn: async () => (await api.get(`/admin/notifications/inbox/${encodeURIComponent(itemId)}`)).data,
    retry: false,
  })

  if (q.isPending) return <KpiTile bare label="" state="loading" />

  const status = q.isError ? q.error?.response?.status : undefined
  const unavailable = status === 503 || (!q.isError && !q.data?.available)
  const item = !q.isError && q.data?.available ? q.data.item : null

  if (q.isError && status !== 503 && status !== 404) {
    return (
      <div data-alert-item-error className="space-y-2 text-sm">
        {status === 403 ? (
          <p className="text-ink-slate">{t('console.dash.forbidden')}</p>
        ) : (
          <KpiTile bare label="" state="error" onRetry={() => q.refetch()} />
        )}
        <button type="button" onClick={onBack} className={LINK_BTN}>
          {t('console.bell.page.showAll')}
        </button>
      </div>
    )
  }

  if (unavailable) {
    // The alert store answered 503 / available:false: unreachable, never "not found" and never empty.
    return (
      <div className="space-y-2 rounded-md bg-block-wash p-3 text-sm">
        <p className="m-0 flex items-center gap-1.5 font-semibold text-block">
          <DatabaseIcon className="size-4" aria-hidden />
          {t('tileValue.unreachable')}
        </p>
        <p className="m-0 text-ink-slate">{t('console.bell.readOnlyBody')}</p>
        <button type="button" onClick={() => q.refetch()} className={LINK_BTN}>
          {t('console.kpi.retry')}
        </button>
      </div>
    )
  }

  if (!item) {
    // 404: unknown id or outside this role's areas (the server never says which).
    return (
      <div data-alert-item-missing className="space-y-2 text-sm">
        <p className="m-0 flex items-center gap-1.5 font-semibold text-ink">
          <SearchXIcon className="size-4 text-ink-slate" aria-hidden />
          {t('console.bell.page.notFoundTitle')}
        </p>
        <p className="m-0 text-ink-slate">{t('console.bell.page.notFoundBody')}</p>
        <button type="button" onClick={onBack} className={LINK_BTN}>
          {t('console.bell.page.showAll')}
        </button>
      </div>
    )
  }

  return (
    <div className="rounded-lg border border-seam bg-panel">
      <AlertDetail
        item={item}
        canAct={canAct}
        readOnly={Boolean(q.data?.stale_since)}
        position={{ index: 1, total: 1 }}
        onPrev={() => {}}
        onNext={() => {}}
        onBack={onBack}
        actions={actions}
      />
    </div>
  )
}
