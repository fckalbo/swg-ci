import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { getIntelStatus, postIntelRefresh } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

function hoursSince(isoOrEpoch) {
  if (isoOrEpoch == null || isoOrEpoch === '') return null
  let ms
  if (typeof isoOrEpoch === 'number') {
    ms = isoOrEpoch > 1e12 ? isoOrEpoch : isoOrEpoch * 1000
  } else {
    ms = Date.parse(String(isoOrEpoch))
  }
  if (!Number.isFinite(ms)) return null
  return Math.max(0, (Date.now() - ms) / 3_600_000)
}

function feedBadgeLabel(t, badge, status) {
  const raw = String(badge || status || '').toLowerCase()
  if (raw.includes('stale')) return t('intel.feedBadgeStale')
  if (raw.includes('ok') || raw.includes('fresh') || raw.includes('current')) return t('intel.feedBadgeCurrent')
  return t('intel.feedBadgeUnknown')
}

function modeLabel(t, s, enabled, stale) {
  if (!enabled) return t('intel.modeOff')
  if (stale) return t('intel.modeStale')
  return t('intel.modeReady')
}

export default function ThreatIntelPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin } = useAuth()
  const qc = useQueryClient()

  const statusQ = useQuery({
    queryKey: ['admin', 'intel', 'status'],
    queryFn: getIntelStatus,
    refetchInterval: 30_000,
    enabled: isAdmin,
  })

  const refreshMut = useMutation({
    mutationFn: () => postIntelRefresh({ airgap: false }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['admin', 'intel'] }),
  })
  const airgapMut = useMutation({
    mutationFn: () => postIntelRefresh({ airgap: true }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['admin', 'intel'] }),
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="intel.title"
        pageSubtitleKey="intel.subtitle"
        honesty="intel.honesty"
      />
    )
  }

  const s = statusQ.data || {}
  const enabled = Boolean(s.ff_intel_enabled || s.threat_feed_enabled)
  const lastSync = s.synced_at || s.last_sync || null
  const ageH =
    typeof s.sync_age_seconds === 'number' ? s.sync_age_seconds / 3600 : hoursSince(lastSync)
  const stale = ageH != null && ageH >= 24
  const counts = s.counts || {}
  const freshness = s.freshness || {}
  const feeds = Array.isArray(freshness.feeds) ? freshness.feeds : []

  let banner = t('intel.okTitle')
  let bannerBody = ageH == null ? '' : t('intel.okBody', { hours: ageH < 1 ? '<1' : Math.round(ageH) })
  let tone = 'allow'
  if (!enabled) {
    banner = t('intel.disabledTitle')
    bannerBody = t('intel.disabledBody')
    tone = 'neutral'
  } else if (stale || s.airgap_inhibit_stale) {
    banner = t('intel.staleTitle')
    bannerBody = t('intel.staleBody', { hours: ageH == null ? '?' : Math.round(ageH) })
    tone = 'neutral'
  }

  return (
    <AdvancedStandardPage
      title={t('intel.title')}
      subtitle={t('intel.subtitle')}
      honesty={t('intel.honesty')}
      actions={
        <>
          <Button variant="secondary" disabled={refreshMut.isPending || airgapMut.isPending} onClick={() => refreshMut.mutate()}>
            {t('intel.syncNow')}
          </Button>
          <Button variant="ghost" disabled={refreshMut.isPending || airgapMut.isPending} onClick={() => airgapMut.mutate()}>
            {t('intel.syncAirgap')}
          </Button>
        </>
      }
    >
      {statusQ.isPending ? (
        <State kind="skeleton" />
      ) : statusQ.isError ? (
        <State kind="error" title={t('common.loadError')} onAction={() => void statusQ.refetch()} actionLabel={t('common.refresh')}>
          {formatApiError(statusQ.error)}
        </State>
      ) : (
        <>
          <div className="rounded-lg border border-seam bg-panel p-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <p className="font-medium text-ink">{banner}</p>
                {bannerBody ? <p className="mt-1 text-sm text-ink-slate">{bannerBody}</p> : null}
              </div>
              <Chip tone={tone}>{modeLabel(t, s, enabled, stale)}</Chip>
            </div>
            <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-ink-slate">{t('intel.lastSync')}</dt>
                <dd className="font-mono text-xs text-ink">{lastSync ? String(lastSync) : '—'}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('intel.mode')}</dt>
                <dd className="text-ink">{modeLabel(t, s, enabled, stale)}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('intel.urls')}</dt>
                <dd className="font-mono tabular-nums text-ink">{counts.urls ?? counts.url ?? '—'}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('intel.domains')}</dt>
                <dd className="font-mono tabular-nums text-ink">{counts.domains ?? counts.domain ?? '—'}</dd>
              </div>
            </dl>
          </div>

          <section className="rounded-lg border border-seam bg-panel">
            <header className="border-b border-seam px-4 py-3">
              <h2 className="text-sm font-semibold text-ink">{t('intel.feedsTitle')}</h2>
            </header>
            {feeds.length === 0 ? (
              <State kind="empty" title={t('intel.feedsEmpty')} />
            ) : (
              <ul className="divide-y divide-seam text-sm">
                {feeds.map((f) => {
                  const ageHFeed =
                    f.last_sync_age == null ? null : Math.max(0, Number(f.last_sync_age) / 3600)
                  return (
                    <li key={f.name} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                      <span className="font-medium text-ink">{f.name}</span>
                      <span className="text-xs text-ink-slate">
                        {ageHFeed == null
                          ? t('intel.feedBadgeUnknown')
                          : t('intel.feedAgeHours', { hours: ageHFeed < 1 ? '<1' : Math.round(ageHFeed) })}{' '}
                        · {feedBadgeLabel(t, f.badge, f.status)}
                      </span>
                    </li>
                  )
                })}
              </ul>
            )}
          </section>

          {refreshMut.isError || airgapMut.isError ? (
            <State kind="error" title={t('intel.syncFailed')}>
              {formatApiError(refreshMut.error || airgapMut.error)}
            </State>
          ) : null}
        </>
      )}
    </AdvancedStandardPage>
  )
}
