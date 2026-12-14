import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { RefreshCwIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/** Ads/malware block-list feed merged into tenant block list (ported from BlocklistFeedCard). */
export function BlocklistFeedPanel() {
  const { t } = useTranslation('protect')
  const { canPolicyEdit } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['admin', 'blocklist-feed'],
    queryFn: async () => (await api.get('/admin/blocklist/feed')).data,
    refetchInterval: 30_000,
  })

  const refresh = useMutation({
    mutationFn: async () => (await api.post('/admin/blocklist/feed/refresh')).data,
    onSuccess: () => {
      window.setTimeout(() => qc.invalidateQueries({ queryKey: ['admin', 'blocklist-feed'] }), 5000)
    },
  })

  const d = q.data
  if (q.isPending) return null
  if (q.isError) {
    return (
      <Notice tone="warning" title={t('blocklistFeed.loadError')}>
        {formatApiError(q.error)}
      </Notice>
    )
  }
  if (!d) return null

  const hours = Math.round((d.interval_seconds || 0) / 3600)

  return (
    <div className="rounded-lg border border-seam bg-panel p-4">
      <h2 className="text-sm font-semibold text-ink">{t('blocklistFeed.title')}</h2>
      <p className="mt-1 text-xs text-ink-slate">{t('blocklistFeed.hint', { hours })}</p>
      <dl className="mt-3 grid gap-1 text-sm sm:grid-cols-2">
        <div>
          <dt className="text-ink-slate">{t('blocklistFeed.sources')}</dt>
          <dd>{Object.keys(d.sources || {}).join(', ') || '—'}</dd>
        </div>
        <div>
          <dt className="text-ink-slate">{t('blocklistFeed.size')}</dt>
          <dd>{(d.size ?? 0).toLocaleString()}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="text-ink-slate">{t('blocklistFeed.last')}</dt>
          <dd>
            {d.last
              ? `${new Date(d.last.last_run).toLocaleString()} · ${t('blocklistFeed.downloaded', { n: (d.last.downloaded ?? 0).toLocaleString() })}`
              : t('blocklistFeed.never')}
          </dd>
        </div>
      </dl>
      {canPolicyEdit ? (
        <Button
          variant="secondary"
          className="mt-3"
          disabled={refresh.isPending || !d.enabled}
          onClick={() => refresh.mutate()}
        >
          <RefreshCwIcon className={`size-4 ${refresh.isPending ? 'animate-spin' : ''}`} aria-hidden />
          {t('blocklistFeed.refresh')}
        </Button>
      ) : null}
      {refresh.isSuccess ? <p className="mt-2 text-xs text-ink-slate">{t('blocklistFeed.started')}</p> : null}
      {refresh.error ? (
        <p className="mt-2 text-xs text-block">{formatApiError(refresh.error)}</p>
      ) : null}
    </div>
  )
}
