import { useConsoleW8, withoutW8Read } from '@/app/consoleW8.js'
import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import { useEdition } from '@/app/EditionContext.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { api } from '@/shared/lib/api.js'
import OverviewPage from '@/features/overview/OverviewPage.jsx'
import { ROLE_VIEWS } from './catalog.js'
import { defaultViewForAuth, tilesForView, viewsForAuth } from './access.js'
import { readPreferredView, writePreferredView } from './preferView.js'
import { RoleTile } from './RoleTile.jsx'
import { useRoleViewData } from './useRoleViewData.js'
import { ViewSwitcher } from './ViewSwitcher.jsx'
import { cn } from '@/lib/utils'

/**
 * W4-VIEWS role landing. Falls back to the classic Overview when the session
 * has no mapped role view (e.g. policy_editor alone).
 */
/** @param {{ view?: import('./catalog.js').RoleViewId }} props  `view` (the /wallboard route) wins over the stored view. */
export default function RoleLandingPage({ view } = {}) {
  const { t } = useTranslation('views')
  const auth = useAuth()
  const { data: edition } = useEdition()
  const available = useMemo(() => viewsForAuth(auth), [auth])
  const [viewId, setViewId] = useState(() => defaultViewForAuth(auth, view || readPreferredView()))

  useEffect(() => {
    const next = defaultViewForAuth(auth, viewId || view || readPreferredView())
    if (next !== viewId) setViewId(next)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- re-sync when roles hydrate
  }, [auth.hydrated, auth.isAdmin, auth.isSocAnalyst, auth.canAuditRead, available.join('|')])

  const wallboard = Boolean(viewId && ROLE_VIEWS[viewId]?.wallboard)
  // W8 console off (or not known): a tile that reads a W8-only route is "not measured" (app/consoleW8.js).
  const { on: consoleW8 } = useConsoleW8()
  const tiles = (viewId ? tilesForView(auth, viewId) : []).map((tile) => (consoleW8 ? tile : withoutW8Read(tile)))

  // GET /api/user/preferences is require_role("console") (user_prefs.py:92): the shared shell gate.
  const prefsEnabled = Boolean(shellSurfaceAccess(auth).preferences)
  const prefsQ = useQuery({
    queryKey: ['user', 'preferences'],
    queryFn: async () => (await api.get('/api/user/preferences')).data?.preferences ?? null,
    enabled: prefsEnabled && !wallboard && available.length > 0,
    retry: false,
  })
  const refreshSec = wallboard ? 30 : (prefsQ.data?.dashboard_refresh_sec ?? 30)
  const refetchIntervalMs = refreshSec === 0 ? false : refreshSec * 1000

  const dataById = useRoleViewData({
    tiles: available.length > 0 ? tiles : [],
    refetchIntervalMs,
    t,
    layout: edition?.layout ?? null,
  })

  function onSwitch(id) {
    setViewId(id)
    writePreferredView(id)
  }

  if (auth.hydrated && available.length === 0) {
    return <OverviewPage />
  }

  if (!viewId) {
    return (
      <StandardPage title={t('page.title')}>
        <State kind="skeleton" />
      </StandardPage>
    )
  }

  return (
    <StandardPage
      title={t(`views.${viewId}.title`)}
      subtitle={t(`views.${viewId}.subtitle`)}
      actions={
        <div className="flex flex-wrap items-center gap-3">
          <ViewSwitcher views={available} value={viewId} onChange={onSwitch} />
          <Link
            to="/overview"
            data-testid="classic-overview-link"
            className="text-sm text-ink-slate underline-offset-2 hover:underline"
          >
            {t('switcher.classicOverview')}
          </Link>
          {wallboard ? (
            <span className="text-sm text-ink-slate" data-testid="wallboard-refresh">
              {t('wallboard.autoRefresh', { seconds: 30 })}
            </span>
          ) : null}
        </div>
      }
      notice={
        <>
          {wallboard ? (
            <Notice tone="info" title={t('wallboard.noticeTitle')}>
              {t('wallboard.noticeDetail')}
            </Notice>
          ) : null}
          {viewId === 'soc' ? (
            <Notice tone="info" title={t('soc.casesHonestyTitle')}>
              {t('soc.casesHonestyDetail')}
            </Notice>
          ) : null}
        </>
      }
    >
      <div
        data-testid={`role-view-${viewId}`}
        data-wallboard={wallboard ? '1' : undefined}
        className={cn('grid gap-4 sm:grid-cols-2 xl:grid-cols-3', wallboard && 'gap-6')}
      >
        {tiles.map((tile) => {
          const state = dataById[tile.id] || {
            loading: false,
            error: false,
            value: null,
            notMeasured: Boolean(tile.notMeasured),
          }
          const showNotMeasured =
            state.notMeasured || (!state.loading && !state.error && state.value == null)
          return (
            <RoleTile
              key={tile.id}
              tileId={tile.id}
              href={tile.href}
              value={state.value}
              loading={state.loading}
              error={state.error}
              notMeasured={showNotMeasured}
              wallboard={wallboard}
            />
          )
        })}
      </div>
    </StandardPage>
  )
}
