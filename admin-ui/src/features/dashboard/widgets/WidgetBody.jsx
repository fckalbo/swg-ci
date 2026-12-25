import { CircleAlertIcon, CircleCheckIcon, CircleDashedIcon, DatabaseIcon, InfoIcon, LockIcon, TriangleAlertIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING, KpiTile } from '@/components/KpiTile.jsx'
import { gatewaySyncState } from '@/app/gatewaySync.js'
import { useEdition } from '@/app/EditionContext.jsx'
import { useInboxSummary } from '@/features/alerts/bell/useInbox.js'
import TrendMini from '@/features/trends/TrendMini.jsx'
import { cn } from '@/lib/utils'
import { Bdi, formatNumber, formatPercent, formatTime } from '@/shared/ui/Bdi.jsx'
import { formatTileValue } from '@/features/role-views/formatTileValue.js'
import { diskUsageView } from '@/features/system/lib/diskUsageView.js'
import HealthStripItem from '../HealthStripItem.jsx'
import { CARRIED_TILE } from './carriedTiles.js'
import { errorKind, useWidgetRead } from './widgetData.js'

/** i18n key segment of a widget id ("kpi.requests" → "kpi_requests"). */
export function widgetKey(id) {
  return String(id).replace(/\./g, '_')
}

/** @param {string} id @param {(k: string, o?: object) => string} t */
export function widgetTitle(id, t) {
  // A widget that carries a role-view tile keeps that tile's title (views.json), in every language.
  if (CARRIED_TILE[id]) return t(`tiles.${CARRIED_TILE[id]}.title`, { defaultValue: id })
  return t(`console.widget.${widgetKey(id)}.title`, { defaultValue: id })
}

const SERIES_TONE = { allowed: 'neutral', blocked: 'block', opened_safely: 'safe', warned: 'neutral2', checked: 'neutral' }

/** Honest message for a read the server refused or could not answer. */
function Refused({ kind, onRetry }) {
  const { t } = useTranslation()
  if (kind === 'forbidden') {
    return (
      <p className="flex items-start gap-1.5 text-sm text-ink-slate">
        <LockIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
        {t('console.dash.forbidden')}
      </p>
    )
  }
  if (kind === 'licence') {
    return (
      <div className="space-y-1 text-sm text-ink-slate">
        <p className="flex items-start gap-1.5">
          <CircleDashedIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          {t('console.dash.licenceNeededBody')}
        </p>
        <Link to="/settings/licence" className={cn('text-xs font-medium text-petrol hover:underline', FOCUS_RING)}>
          {t('console.dash.licenceLink')}
        </Link>
      </div>
    )
  }
  if (kind === 'module_off') {
    return <p className="text-sm text-ink-slate">{t('console.dash.moduleOff')}</p>
  }
  if (kind === 'range') {
    return <KpiTile bare label="" state="not-measured" reason={t('console.trend.rangeUnavailable')} />
  }
  return <KpiTile bare label="" state="error" onRetry={onRetry} />
}

/**
 * A KPI-style widget over one read.
 * @param {{ id: any, map: (data: any, t: any, lang: string) => { value?: any, hint?: any, tone?: any, empty?: boolean } | null, note?: string }} props
 */
function KpiRead({ id, map, note }) {
  const { t, i18n } = useTranslation()
  const q = useWidgetRead(id)
  if (q.isPending) return <KpiTile bare label="" state="loading" />
  if (q.isError) return <Refused kind={errorKind(q.error)} onRetry={() => q.refetch()} />
  const v = map(q.data, t, i18n.language)
  if (!v) return <KpiTile bare label="" state="not-measured" reason={t('console.kpi.notMeasuredBody')} />
  return (
    <div>
      <KpiTile bare label="" state={v.empty ? 'empty' : 'default'} value={v.value} hint={v.hint} tone={v.tone} />
      {note ? <p className="mt-2 text-xs text-ink-slate">{note}</p> : null}
    </div>
  )
}

function num(n, lang) {
  return formatNumber(n, lang)
}

function TrendRead({ id }) {
  const { t } = useTranslation()
  const q = useWidgetRead(id)
  if (q.isPending) return <KpiTile bare label="" state="loading" />
  if (q.isError) return <Refused kind={errorKind(q.error)} onRetry={() => q.refetch()} />
  const d = q.data || {}
  if (d.available === false || d.recorded === false || !Array.isArray(d.series)) {
    const reason = d.reason === 'prometheus_unreachable' ? t('console.trend.prometheusUnreachable') : t('console.kpi.notMeasuredBody')
    return <KpiTile bare label="" state="not-measured" reason={reason} />
  }
  const series = d.series.map((s) => ({
    id: s.id,
    label: t(`console.trend.series.${s.id}`, { defaultValue: s.id }),
    tone: SERIES_TONE[/** @type {keyof typeof SERIES_TONE} */ (s.id)] || 'neutral',
    points: (s.points || []).map((p) => [Number(p[0]), p[1] == null ? null : Number(p[1])]),
  }))
  const parts = series
    .map((s) => t('console.trend.part', { series: s.label, total: s.points.reduce((a, [, v]) => a + (v ?? 0), 0) }))
    .join(', ')
  return (
    <TrendMini
      series={series}
      gaps={Array.isArray(d.gaps) ? d.gaps : []}
      bucketSeconds={Number(d.bucket_seconds) || 3600}
      ariaSummary={t('console.trend.summary', { label: widgetTitle(id, t), parts })}
    />
  )
}

function TopBlocked() {
  const { t, i18n } = useTranslation()
  const q = useWidgetRead('top.blockedSites')
  if (q.isPending) return <KpiTile bare label="" state="loading" />
  if (q.isError) return <Refused kind={errorKind(q.error)} onRetry={() => q.refetch()} />
  const items = Array.isArray(q.data?.items) ? q.data.items : []
  if (!items.length) {
    return (
      <p className="flex items-start gap-1.5 text-sm text-ink-slate">
        <CircleCheckIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
        {t('console.val.nothingBlocked')}
      </p>
    )
  }
  const max = Math.max(...items.map((i) => Number(i.count) || 0), 1)
  return (
    <div>
      <p className="mb-2 text-xs text-ink-slate">{t('console.val.last24h')}</p>
      <ol className="m-0 list-none space-y-2 p-0">
        {items.map((it) => (
          <li key={it.domain}>
            <div className="flex items-baseline justify-between gap-2 text-sm">
              <span className="min-w-0 truncate font-mono text-ink">
                <Bdi ltr>{it.domain}</Bdi>
              </span>
              <span className="shrink-0 font-semibold text-ink tabular-nums">
                <Bdi ltr>{num(it.count, i18n.language)}</Bdi>
                <span className="sr-only"> {t('console.val.blocksCount', { count: it.count })}</span>
              </span>
            </div>
            <div className="mt-1 h-1 rounded-full bg-panel-sunk" aria-hidden>
              <div className="h-1 rounded-full bg-block" style={{ width: `${Math.round(((Number(it.count) || 0) / max) * 100)}%` }} />
            </div>
          </li>
        ))}
      </ol>
      {q.data?.window_complete === false ? (
        <p className="mt-2 text-xs text-ink-slate">{t('console.val.sampled', { count: q.data.rows_scanned })}</p>
      ) : null}
    </div>
  )
}

function AlertsOpen() {
  const { t, i18n } = useTranslation()
  const q = useInboxSummary()
  if (q.isPending) return <KpiTile bare label="" state="loading" />
  if (q.isError) return <Refused kind={errorKind(q.error)} onRetry={() => q.refetch()} />
  const s = q.data
  if (!s?.available || !s.counts) {
    // The inbox answered available:false: unreachable, never 0 or All clear (same rule as the bell).
    return (
      <div className="space-y-1.5 text-sm">
        <p className="flex items-start gap-1.5 font-semibold text-block">
          <DatabaseIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          {t('tileValue.unreachable')}
        </p>
        <p className="text-xs text-ink-slate">{t('console.bell.readOnlyBody')}</p>
        <button
          type="button"
          onClick={() => q.refetch()}
          className={cn('inline-flex h-7 items-center rounded-md border border-seam-strong bg-panel px-2.5 text-xs font-medium text-ink hover:bg-panel-sunk', FOCUS_RING)}
        >
          {t('console.kpi.retry')}
        </button>
      </div>
    )
  }
  const open = s.counts.open || {}
  const total = Number(open.critical || 0) + Number(open.warning || 0) + Number(open.info || 0)
  if (!total) {
    return (
      <div className="space-y-1 text-sm">
        <p className="flex items-center gap-1.5 font-semibold text-ink">
          <CircleCheckIcon className="size-4 text-ink-slate" aria-hidden />
          {t('console.val.alertsAllClear')}
        </p>
        <p className="text-xs text-ink-slate">{t('console.bell.allClearAt', { time: formatTime(s.as_of, i18n.language) || '—' })}</p>
        {s.unchecked_checks?.length ? (
          <p className="text-xs text-ink-slate">{t('console.val.alertsUnchecked', { count: s.unchecked_checks.length })}</p>
        ) : null}
      </div>
    )
  }
  const rows = [
    ['critical', CircleAlertIcon, 'text-block'],
    ['warning', TriangleAlertIcon, 'text-safe'],
    ['info', InfoIcon, 'text-ink-slate'],
  ]
  return (
    <ul className="m-0 list-none space-y-1.5 p-0 text-sm">
      {rows.map(([sev, Icon, tone]) => (
        <li key={sev} className="flex items-center gap-2">
          <Icon className={cn('size-4', tone)} aria-hidden />
          <span className="flex-1 text-ink">{t(`console.bell.group.${sev}`)}</span>
          <span className={cn('font-semibold tabular-nums', tone)}>
            <Bdi ltr>{num(open[sev] || 0, i18n.language)}</Bdi>
          </span>
        </li>
      ))}
    </ul>
  )
}

function minCertDays(d) {
  const cands = [
    ['ca', d?.ca?.days_left],
    ['leaf', d?.leaf?.days_left],
  ].filter(([, v]) => v != null && Number.isFinite(Number(v)))
  if (!cands.length) return null
  cands.sort((a, b) => Number(a[1]) - Number(b[1]))
  return { which: cands[0][0], days: Math.floor(Number(cands[0][1])) }
}

/** @param {{ items: any[] }} props */
function HealthStrip({ items }) {
  const { t, i18n } = useTranslation()
  const ids = new Set((items || []).map((i) => i.id))
  const sys = useWidgetRead('health.system')
  const certs = useWidgetRead('certs.expiry', { enabled: ids.has('certificates') })
  const dir = useWidgetRead('health.directory', { enabled: ids.has('directory') })
  const rbi = useWidgetRead('health.rbi', { enabled: ids.has('safe_browser') })
  const lang = i18n.language
  const sd = sys.data || {}

  /** @returns {{ status: any, detail: string, plane: 'management' | 'data' | null }} */
  const view = (item) => {
    // Internet / upstream: the layout registry still marks it not measured, but system-health now carries
    // the synthetic probe's own answer (W8C-3, ``upstream.status``): show that, which is "not set up"
    // whenever the probe is not installed. Every other not-measured item stays not measured.
    if (item.state === 'not-measured' && item.id !== 'upstream') {
      return { status: 'not-measured', detail: t('console.health.detail.dbReplica'), plane: null }
    }
    const pending = (q) => q.isPending
    switch (item.id) {
      case 'gateways': {
        if (pending(sys) || sys.isError) return { status: sys.isError ? 'error' : 'loading', detail: '', plane: 'data' }
        const g = gatewaySyncState(sd.components)
        if (!g.total) return { status: 'not-measured', detail: t('console.health.detail.gatewaysUnknown'), plane: 'data' }
        return {
          status: g.up === g.total ? 'ok' : g.up === 0 ? 'critical' : 'warning',
          detail: t('console.health.detail.gatewaysUp', { up: g.up, total: g.total }),
          plane: 'data',
        }
      }
      case 'ai_check': {
        if (pending(sys) || sys.isError) return { status: sys.isError ? 'error' : 'loading', detail: '', plane: null }
        // W6F AI-WEIGHTS R3e: AI checks not measured (Health Triton row unknown) is never "ready".
        const triton = (sd.components || []).find((c) => c && c.id === 'triton')
        if (sd.models_state === 'not_measured' || (triton?.status === 'unknown' && triton?.detail === 'ai_checks_not_measured')) {
          return { status: 'not-measured', detail: t('console.health.detail.aiNotMeasured'), plane: null }
        }
        if (typeof sd.models_ready !== 'boolean') return { status: 'not-measured', detail: '', plane: null }
        return sd.models_ready
          ? { status: 'ok', detail: t('console.health.detail.aiReady'), plane: null }
          : { status: 'warning', detail: t('console.health.detail.aiNotReady'), plane: null }
      }
      case 'upstream': {
        if (pending(sys) || sys.isError) return { status: sys.isError ? 'error' : 'loading', detail: '', plane: 'data' }
        const u = sd.upstream || {}
        if (u.status === 'ok') return { status: 'ok', detail: t('console.health.detail.upOk'), plane: 'data' }
        if (u.status === 'down') return { status: 'critical', detail: t('console.health.detail.upDown'), plane: 'data' }
        if (u.status === 'stale') return { status: 'warning', detail: t('console.health.detail.upStale', { time: formatTime(u.checked_at, lang) }), plane: 'data' }
        if (u.status === 'not_set_up') return { status: 'not-set-up', detail: t('console.health.detail.upNotSetUp'), plane: 'data' }
        return { status: 'not-measured', detail: t('console.health.detail.upNotMeasured'), plane: 'data' }
      }
      case 'certificates': {
        if (!certs.isSuccess) return { status: certs.isError ? 'error' : 'loading', detail: '', plane: null }
        const m = minCertDays(certs.data)
        if (!m) return { status: 'not-measured', detail: t('console.val.certNone'), plane: null }
        return {
          status: m.days <= 7 ? 'critical' : m.days <= 30 ? 'warning' : 'ok',
          detail: t('console.health.detail.certDays', { days: m.days }),
          plane: null,
        }
      }
      case 'directory': {
        const d = dir.data || {}
        if (!dir.isSuccess) return { status: dir.isError ? 'error' : 'loading', detail: '', plane: null }
        if (d.in_progress) return { status: 'ok', detail: t('console.health.detail.dirRunning'), plane: null }
        if (d.last_sync) return { status: 'ok', detail: t('console.health.detail.dirLast', { time: formatTime(d.last_sync, lang) }), plane: null }
        return { status: 'not-set-up', detail: t('console.health.detail.dirOff'), plane: null }
      }
      case 'safe_browser': {
        const d = rbi.data || {}
        if (!rbi.isSuccess) return { status: rbi.isError ? 'error' : 'loading', detail: '', plane: 'data' }
        if (d.available === false) return { status: 'warning', detail: t('console.health.detail.rbiOff'), plane: 'data' }
        const active = d.active_sessions ?? d.active
        const max = d.max_sessions ?? d.capacity
        if (active == null) return { status: 'not-measured', detail: t('console.kpi.notMeasured'), plane: 'data' }
        return {
          status: 'ok',
          detail: max != null ? t('console.health.detail.rbiSessions', { active, max }) : t('console.health.detail.rbiActive', { active }),
          plane: 'data',
        }
      }
      default:
        return { status: 'elsewhere', detail: t('console.health.detail.seeHealth'), plane: null }
    }
  }

  return (
    <ul className="m-0 grid list-none grid-cols-1 gap-2 p-0 sm:grid-cols-2 lg:grid-cols-4">
      {(items || []).map((item) => {
        const v = view(item)
        return (
          <HealthStripItem
            key={item.id}
            status={v.status}
            label={t(`console.health.item.${item.id}`, { defaultValue: item.id })}
            plane={v.plane}
            detail={v.detail}
            href="/health"
          />
        )
      })}
    </ul>
  )
}

/**
 * The body of one widget. The layout state from the server decides first: licence-needed and
 * not-measured widgets never read data.
 *
 * @param {{ widget: { id: string, state?: string, notMeasured?: string, licence?: string }, healthStrip?: any[] }} props
 */
/** A carried role-view tile: the tile's own formatter over the same read (carriedTiles.js). */
function CarriedTile({ id }) {
  const { data: edition } = useEdition()
  const tileId = CARRIED_TILE[id]
  return <KpiRead id={id} map={(d, tt) => {
    const value = formatTileValue(tileId, d, tt, { layout: edition?.layout ?? null })
    return value == null ? null : { value }
  }} />
}

/** People by blocks, as daily pseudonym codes only (top-subjects, R12 / R21): no name, team or PC. */
function TopUsers() {
  const { t, i18n } = useTranslation()
  const q = useWidgetRead('top.users')
  if (q.isPending) return <KpiTile bare label="" state="loading" />
  if (q.isError) return <Refused kind={errorKind(q.error)} onRetry={() => q.refetch()} />
  const items = Array.isArray(q.data?.items) ? q.data.items : []
  const unattributed = Number(q.data?.unattributed_blocks || 0)
  return (
    <div className="space-y-2 text-sm">
      {items.length ? (
        <ol className="m-0 list-none space-y-1 p-0">
          {items.map((it) => (
            <li key={it.code} className="flex items-center gap-2">
              <span className="flex-1 truncate font-mono text-xs text-ink">
                <Bdi ltr>{String(it.code)}</Bdi>
              </span>
              <span className="font-semibold tabular-nums text-ink">
                <Bdi ltr>{num(Number(it.count) || 0, i18n.language)}</Bdi>
              </span>
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-ink-slate">{t('console.val.usersNone')}</p>
      )}
      {unattributed ? <p className="text-xs text-ink-slate">{t('console.val.usersUnattributed', { count: unattributed })}</p> : null}
      <p className="text-xs text-ink-slate">{t('console.val.usersCodes')}</p>
    </div>
  )
}

export default function WidgetBody({ widget, healthStrip = [] }) {
  const { t } = useTranslation()
  const id = widget.id
  if (widget.state === 'licence-needed') {
    return (
      <div className="space-y-1 text-sm text-ink-slate">
        <p className="flex items-center gap-1.5 font-semibold text-ink-slate">
          <CircleDashedIcon className="size-4" aria-hidden />
          {t('console.dash.licenceNeeded')}
        </p>
        <p>{t('console.dash.licenceNeededBody')}</p>
        <Link to="/settings/licence" className={cn('text-xs font-medium text-petrol hover:underline', FOCUS_RING)}>
          {t('console.dash.licenceLink')}
        </Link>
      </div>
    )
  }
  if (widget.state === 'not-measured') {
    return <KpiTile bare label="" state="not-measured" reason={widget.notMeasured} />
  }

  switch (id) {
    case 'kpi.requests':
      return (
        <KpiRead
          id="kpi.requests"
          map={(d, tt, lang) => {
            if (d?.allow == null && d?.block == null && d?.rbi == null) return null
            const allow = Number(d.allow || 0)
            const block = Number(d.block || 0)
            const rbi = Number(d.rbi || 0)
            const total = allow + block + rbi
            if (!total) return { empty: true, hint: tt('console.val.noRequests') }
            return {
              value: num(total, lang),
              hint: tt('console.val.requestsHint', { allow: num(allow, lang), block: num(block, lang), rbi: num(rbi, lang) }),
            }
          }}
        />
      )
    case 'trend.traffic':
    case 'trend.ai':
      return <TrendRead id={id} />
    case 'top.blockedSites':
      return <TopBlocked />
    case 'alerts.open':
      return <AlertsOpen />
    case 'health.strip':
      return <HealthStrip items={healthStrip} />
    case 'gauge.fleet':
      return (
        <KpiRead
          id="gauge.fleet"
          note={t('console.val.fleetUnknown')}
          map={(d, tt, lang) => {
            const h = d?.health
            if (!h || h.total == null) return null
            if (!Number(h.total)) return { empty: true, hint: tt('console.val.noPcs') }
            return {
              value: (
                <span>
                  <Bdi ltr>{num(h.onPath ?? 0, lang)}</Bdi>{' '}
                  <span className="text-base text-ink-slate">{tt('console.val.ofTotal', { total: num(h.total, lang) })}</span>
                </span>
              ),
              hint: tt('console.val.fleetHint', { silent: num(h.silent ?? 0, lang) }),
              tone: Number(h.silent) > 0 ? 'warning' : 'default',
            }
          }}
        />
      )
    case 'gauge.licence':
      return (
        <KpiRead
          id="gauge.licence"
          note={t('console.val.licenceNoPoll')}
          map={(d, tt, lang) => {
            const seats = d?.utilization?.named_seats
            if (!seats || seats.active == null) return null
            if (!seats.max) return { value: num(seats.active, lang), hint: tt('console.val.noSeatLimit') }
            return {
              value: (
                <span>
                  <Bdi ltr>{num(seats.active, lang)}</Bdi>{' '}
                  <span className="text-base text-ink-slate">{tt('console.val.ofTotal', { total: num(seats.max, lang) })}</span>
                </span>
              ),
              hint: tt('console.val.seatsHint'),
              tone: seats.active >= seats.max ? 'warning' : 'default',
            }
          }}
        />
      )
    case 'certs.expiry':
      return (
        <KpiRead
          id="certs.expiry"
          map={(d, tt) => {
            const m = minCertDays(d)
            if (!m) return null
            return {
              value: tt('console.val.certDays', { days: m.days }),
              hint: tt('console.val.certNext', { which: tt(m.which === 'ca' ? 'console.val.certCa' : 'console.val.certLeaf') }),
              tone: m.days <= 7 ? 'critical' : m.days <= 30 ? 'warning' : 'ok',
            }
          }}
        />
      )
    case 'dlp.flags':
      return (
        <KpiRead
          id="dlp.flags"
          note={t('console.val.dlpHint')}
          map={(d, tt, lang) => {
            if (d?.violations_intercepted == null) return null
            const n = Number(d.violations_intercepted)
            if (!n) return { empty: true, hint: tt('console.val.dlpNone') }
            return { value: num(n, lang), hint: tt('console.val.last24h') }
          }}
        />
      )
    case 'cases.open':
      return (
        <KpiRead
          id="cases.open"
          map={(d, tt, lang) => {
            const items = Array.isArray(d?.items) ? d.items : Array.isArray(d?.cases) ? d.cases : null
            const n = items ? items.length : Number(d?.count ?? d?.total)
            if (!Number.isFinite(n)) return null
            if (!n) return { empty: true, hint: tt('console.val.casesHint') }
            return { value: num(n, lang), hint: tt('console.val.casesHint') }
          }}
        />
      )
    case 'appeals.pending':
      return (
        <KpiRead
          id="appeals.pending"
          map={(d, tt, lang) => {
            const list = Array.isArray(d?.appeals) ? d.appeals : null
            if (!list) return null
            if (!list.length) return { empty: true, hint: tt('console.val.appealsHint') }
            return {
              value: num(list.length, lang),
              hint: list.length >= 50 ? tt('console.val.appealsMore', { count: 50 }) : tt('console.val.appealsHint'),
            }
          }}
        />
      )
    case 'rbi.sessions':
      return (
        <KpiRead
          id="rbi.sessions"
          map={(d, tt, lang) => {
            const list = Array.isArray(d?.sessions) ? d.sessions : null
            if (!list) return null
            if (!list.length) return { empty: true, hint: tt('console.val.rbiHint') }
            return { value: num(list.length, lang), hint: tt('console.val.rbiHint') }
          }}
        />
      )
    case 'top.users':
      return <TopUsers />
    case 'system.resources':
      return (
        <KpiRead
          id="system.resources"
          note={t('console.val.cpuRamNotMeasured')}
          map={(d, tt, lang) => {
            const v = diskUsageView(d)
            if (v.unknown || v.percent == null) return null
            const tone = v.alert === 'crit' ? 'critical' : v.alert === 'warn' ? 'warning' : undefined
            return { value: <Bdi ltr>{formatPercent(v.percent / 100, lang)}</Bdi>, hint: tt('console.val.diskUsed'), tone }
          }}
        />
      )
    default:
      if (CARRIED_TILE[id]) return <CarriedTile id={id} />
      // No drawing for this widget in this console version: say so and send to its page.
      return <p className="text-sm text-ink-slate">{t('console.dash.notBuilt')}</p>
  }
}
