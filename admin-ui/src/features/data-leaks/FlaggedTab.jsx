import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { DownloadIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { FilterChip } from '@/components/ksar/FilterChip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { Segmented } from '@/components/ksar/Segmented.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow, TableSkeleton, TableToolbar } from '@/components/ksar/Table.jsx'
import { FlagDrawer } from './FlagDrawer.jsx'
import {
  flagDestination,
  flagFindingSummary,
  flagPersonPc,
  flagPrimaryLabel,
  flagReviewStatus,
  flagSensitivityClass,
  formatFlagTime,
  reviewStatusLabel,
  summarizeFlagMetrics,
} from './lib/flagRow.js'
import {
  getDlpEvents,
  getDlpQueue,
  getDlpQueueStatus,
  getDlpStats,
} from '@/shared/lib/adminApi.js'
import { DLP_EVENTS_LIMIT_MAX } from '@/shared/lib/dlpEventsQuery.js'
import { downloadCsv } from '@/shared/lib/csvExport.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const EVENTS_KEY = ['admin', 'dlp-events']
const AI_CHANNEL = 'ai_prompt'

/**
 * What the AI guard did with an AI row. A preview or an exception must never read like a block.
 * @param {Record<string, unknown>} row @param {(k: string) => string} t
 */
function aiRiskLabel(row, t) {
  const action = String(row.risk_action || '').toLowerCase()
  if (action === 'block') return t('riskBlock')
  if (action === 'alert') return t('riskAlert')
  if (action === 'exception') return t('riskException')
  if (action === 'preview') {
    const would = String(row.ai_would || '').toLowerCase()
    if (would === 'block') return t('riskPreviewBlock')
    if (would === 'record') return t('riskPreviewRecord')
    return t('riskPreviewUnknown')
  }
  return ''
}

/**
 * @param {Record<string, unknown>[]} events
 * @param {'all' | 'reviewing' | 'closed'} filter
 * @param {string} q
 */
function filterEvents(events, filter, q) {
  const needle = q.trim().toLowerCase()
  return events.filter((row) => {
    const status = flagReviewStatus(row)
    if (filter === 'reviewing' && status !== 'under_review') return false
    if (filter === 'closed' && status !== 'dismissed' && status !== 'resolved') return false
    if (!needle) return true
    const hay = [row.user_id, row.device_id, row.filename_meta, row.dest_host, row.triggered_rule]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(needle)
  })
}

/** @param {string} cls @param {(k: string, o?: object) => string} t */
function sensitivityLabel(cls, t) {
  const key = `class${cls.replace(/\s+/g, '')}`
  return t(key, { defaultValue: cls })
}

/** @param {{ title: string, value: number, hint: string }} props */
function KpiPanel({ title, value, hint }) {
  return (
    <div className="rounded-lg border border-seam bg-panel px-4 py-3" data-testid="dlp-kpi-card">
      <p className="text-xs font-medium text-ink-slate">{title}</p>
      <p className="text-2xl font-semibold tabular-nums text-ink">{value}</p>
      <p className="text-xs text-ink-slate">{hint}</p>
    </div>
  )
}

export default function FlaggedTab() {
  const { t } = useTranslation('dataleaks')
  const [searchParams, setSearchParams] = useSearchParams()
  const qc = useQueryClient()
  const aiOnly = searchParams.get('channel') === AI_CHANNEL
  // Previews and exceptions are not violations, so the AI channel reads the whole ledger.
  const ledgerView = searchParams.get('filter') === 'all' || aiOnly ? 'all' : 'violations'
  const [filter, setFilter] = useState('all')
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const pageSize = 25
  const [selected, setSelected] = useState(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const eventsQ = useQuery({
    queryKey: [...EVENTS_KEY, ledgerView, aiOnly ? AI_CHANNEL : 'any'],
    queryFn: () =>
      getDlpEvents({
        limit: DLP_EVENTS_LIMIT_MAX,
        hours: 168,
        view: ledgerView,
        ...(aiOnly ? { channel: AI_CHANNEL } : {}),
      }),
    staleTime: 30_000,
  })

  const queueStatusQ = useQuery({
    queryKey: ['admin', 'dlp-queue-status'],
    queryFn: getDlpQueueStatus,
    staleTime: 30_000,
  })

  const queueQ = useQuery({
    queryKey: ['admin', 'dlp-queue'],
    queryFn: () => getDlpQueue({ limit: 50, hours: 168 }),
    enabled: Boolean(queueStatusQ.data?.configured),
    staleTime: 30_000,
  })

  const statsQ = useQuery({
    queryKey: ['admin', 'dlp-stats', 24],
    queryFn: () => getDlpStats(24),
    staleTime: 30_000,
  })

  const events = eventsQ.data?.items ?? []
  const queueOpen = queueStatusQ.data?.configured ? (queueQ.data?.items ?? []).length : null
  const metrics = useMemo(
    () => summarizeFlagMetrics(events, { queueOpenCount: queueOpen }),
    [events, queueOpen],
  )
  const filtered = useMemo(() => filterEvents(events, filter, q), [events, filter, q])
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const pageRows = filtered.slice((page - 1) * pageSize, page * pageSize)

  const reviewingCount = events.filter((row) => flagReviewStatus(row) === 'under_review').length
  const closedCount = events.filter((row) => {
    const s = flagReviewStatus(row)
    return s === 'dismissed' || s === 'resolved'
  }).length

  function openRow(row) {
    setSelected(row)
    setDrawerOpen(true)
  }

  return (
    <div className="flex flex-col gap-4">
      <Segmented
        label={t('ledgerViewLabel')}
        options={[
          { value: 'violations', label: t('ledgerViolations') },
          { value: 'all', label: t('ledgerAllEvents') },
        ]}
        value={ledgerView}
        onChange={(value) => {
          const next = new URLSearchParams(searchParams)
          if (value === 'violations') next.delete('filter')
          else next.set('filter', 'all')
          setSearchParams(next, { replace: true })
          setPage(1)
        }}
      />

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiPanel
          title={t('kpiToReview')}
          value={metrics.toReview}
          hint={
            metrics.oldestOpenDays != null
              ? t('kpiToReviewHint', { days: metrics.oldestOpenDays })
              : t('kpiToReviewHintUnknown')
          }
        />
        <KpiPanel title={t('kpiFlaggedWeek')} value={metrics.flaggedWeek} hint={t('kpiFlaggedWeekHint', { count: metrics.flaggedWeek })} />
        <KpiPanel title={t('kpiRestricted')} value={metrics.restrictedWeek} hint={t('kpiRestrictedHint')} />
        <KpiPanel title={t('kpiPeople')} value={metrics.peopleWeek} hint={t('kpiPeopleHint')} />
      </div>

      {queueStatusQ.data ? (
        <Notice tone="info" title={t('queueTitle')}>
          {queueStatusQ.data.configured
            ? `${queueStatusQ.data.honesty || t('queueHonesty')} ${t('queueOpenCount', { count: queueQ.data?.items?.length ?? 0 })}`
            : t('queueDisabled')}
        </Notice>
      ) : null}

      {statsQ.data ? (
        <Notice tone="info" title={t('statsTitle')}>
          {t('statsViolations')}: {Number(statsQ.data.violations_intercepted ?? 0).toLocaleString()} — {t('statsViolationsHint')}
        </Notice>
      ) : null}

      <TableToolbar className="justify-between">
        <div className="flex flex-wrap gap-2">
          <FilterChip selected={filter === 'all'} count={events.length} onClick={() => setFilter('all')}>
            {t('filterAll')}
          </FilterChip>
          <FilterChip selected={filter === 'reviewing'} count={reviewingCount} onClick={() => setFilter('reviewing')}>
            {t('filterReviewing')}
          </FilterChip>
          <FilterChip
            selected={aiOnly}
            onClick={() => {
              const next = new URLSearchParams(searchParams)
              if (aiOnly) next.delete('channel')
              else next.set('channel', AI_CHANNEL)
              setSearchParams(next, { replace: true })
              setPage(1)
            }}
          >
            {t('filterAiTools')}
          </FilterChip>
          <FilterChip selected={filter === 'closed'} count={closedCount} onClick={() => setFilter('closed')}>
            {t('filterClosed')}
          </FilterChip>
        </div>
        <Field
          id="dlp-flag-search"
          className="w-full max-w-xs"
          placeholder={t('searchPlaceholder')}
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
        />
      </TableToolbar>

      {eventsQ.isPending ? <TableSkeleton columns={6} label={t('flagsLoading')} /> : null}
      {eventsQ.isError ? (
        <State kind="error" title={t('flagsLoadError')} onAction={() => eventsQ.refetch()}>
          {`${formatApiError(eventsQ.error)} ${t('flagsLoadErrorHint')}`}
        </State>
      ) : null}
      {!eventsQ.isPending && !eventsQ.isError && filtered.length === 0 ? (
        <State kind="empty" title={t('flagsEmpty')}>
          {t('flagsEmptyNext')}
        </State>
      ) : null}

      {filtered.length > 0 ? (
        <Table>
          <TableFrame label={t('tabFlagged')}>
            <TableHead>
              <tr>
                <TableCell header>{t('colTime')}</TableCell>
                <TableCell header>{t('colPersonPc')}</TableCell>
                <TableCell header>{t('colWhatLeft')}</TableCell>
                <TableCell header>{t('colSensitivity')}</TableCell>
                <TableCell header>{t('colWhere')}</TableCell>
                <TableCell header>{t('colReview')}</TableCell>
              </tr>
            </TableHead>
            <tbody>
              {pageRows.map((row) => {
                const sens = flagSensitivityClass(row)
                const dest = flagDestination(row)
                const channelKey =
                  dest.channel === AI_CHANNEL
                    ? 'channelAi'
                    : dest.channel === 'email'
                      ? 'channelEmail'
                      : dest.channel === 'endpoint'
                        ? 'channelEndpoint'
                        : 'channelWeb'
                const aiLabel = dest.channel === AI_CHANNEL ? aiRiskLabel(row, t) : ''
                const review = flagReviewStatus(row)
                return (
                  <TableRow
                    key={row.id || row.correlation_id}
                    className="cursor-pointer hover:bg-panel-sunk"
                    tabIndex={0}
                    onClick={() => openRow(row)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        openRow(row)
                      }
                    }}
                  >
                    <TableCell className="tabular-nums text-ink-slate">{formatFlagTime(row.timestamp, t)}</TableCell>
                    <TableCell>{flagPersonPc(row)}</TableCell>
                    <TableCell>
                      <div className="font-medium text-ink">{flagPrimaryLabel(row)}</div>
                      <div className="text-xs text-ink-slate">{flagFindingSummary(row, t)}</div>
                    </TableCell>
                    <TableCell>
                      <Chip tone="neutral">{sensitivityLabel(sens, t)}</Chip>
                    </TableCell>
                    <TableCell host>
                      <div dir="ltr">{dest.host}</div>
                      <div className="font-sans text-xs text-ink-slate">{t(channelKey)}</div>
                      {aiLabel ? (
                        <Chip tone="neutral" className="mt-1">
                          {aiLabel}
                        </Chip>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <Chip tone={review === 'under_review' ? 'accent' : 'neutral'}>
                        {reviewStatusLabel(review, t)}
                      </Chip>
                    </TableCell>
                  </TableRow>
                )
              })}
            </tbody>
          </TableFrame>
          <TablePager
            from={filtered.length ? (page - 1) * pageSize + 1 : 0}
            to={Math.min(page * pageSize, filtered.length)}
            total={filtered.length}
            note={t('pagerNote')}
            onPrevious={page > 1 ? () => setPage((p) => p - 1) : undefined}
            onNext={page < totalPages ? () => setPage((p) => p + 1) : undefined}
          />
        </Table>
      ) : null}

      <FlagDrawer
        row={selected}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        onSaved={() => {
          void qc.invalidateQueries({ queryKey: EVENTS_KEY })
        }}
      />
    </div>
  )
}

export function FlaggedTabActions({ events }) {
  const { t } = useTranslation('dataleaks')
  if (!events?.length) return null
  return (
    <Button
      variant="secondary"
      type="button"
      onClick={() =>
        downloadCsv(
          'data-leaks-flags.csv',
          [t('colTime'), t('colPersonPc'), t('colWhatLeft'), t('colWhere'), t('colReview')],
          events,
          (row) => [
            row.timestamp || '',
            flagPersonPc(row),
            flagPrimaryLabel(row),
            flagDestination(row).host,
            reviewStatusLabel(flagReviewStatus(row), t),
          ],
        )
      }
    >
      <DownloadIcon className="me-2 size-4" aria-hidden />
      {t('exportCsv')}
    </Button>
  )
}
