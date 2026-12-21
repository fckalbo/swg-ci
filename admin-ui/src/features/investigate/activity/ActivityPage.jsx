import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ChevronRightIcon } from 'lucide-react'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { FilterChip } from '@/components/ksar/FilterChip.jsx'
import { FilterField } from '@/components/ksar/FilterField.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import {
  Table,
  TableCell,
  TableFrame,
  TableHead,
  TablePager,
  TableRow,
  TableSkeleton,
  TableToolbar,
} from '@/components/ksar/Table.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { formatTrafficUser } from '@/shared/lib/trafficSource.js'
import { plainTrafficWhy } from '../lib/plainReason.js'
import { plainVerdictLabel } from '../lib/plainVerdictLabel.js'
import { WhyVerdictDrawer } from './WhyVerdictDrawer.jsx'
import { ACTIVITY_SEARCH_PARAM } from '@/features/investigate/lib/activityLinks.js'

const HOURS_OPTIONS = ['24', '72', '168']
const CHANNEL_OPTIONS = ['web', 'email', 'api', 'all']
const VERDICT_FILTERS = ['all', 'block', 'rbi', 'allow']
const PAGE_SIZE = 50

function verdictTone(action) {
  const v = String(action || '').toLowerCase()
  if (v === 'allow') return 'allow'
  if (v === 'rbi') return 'safe'
  if (v.startsWith('block')) return 'block'
  return 'neutral'
}

function formatDateTime(iso, locale) {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString(locale, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return String(iso)
  }
}

function personPcLabel(row, t) {
  const person = formatTrafficUser(row)
  const host = row.source_hostname || row.device_id || ''
  if (host && person) return `${person} · ${host}`
  if (host) return t('activity.noSignIn', { pc: host })
  return person
}

export default function ActivityPage() {
  const { t, i18n } = useTranslation('investigate')
  const { isHelpdesk, canAuditRead, isSocAnalyst, isAdmin, isSuperadmin } = useAuth()
  const helpdeskOnly =
    Boolean(isHelpdesk) && !canAuditRead && !isSocAnalyst && !isAdmin && !isSuperadmin
  const [searchParams, setSearchParams] = useSearchParams()
  const [searchDraft, setSearchDraft] = useState(searchParams.get(ACTIVITY_SEARCH_PARAM) || '')
  const search = searchParams.get(ACTIVITY_SEARCH_PARAM) || ''
  const verdict = searchParams.get('verdict') || 'all'
  const hours = searchParams.get('hours') || '24'
  const from = searchParams.get('from') || ''
  const to = searchParams.get('to') || ''
  const channel = searchParams.get('channel') || 'web'
  const hideNoise = searchParams.get('noise') !== '0'
  const [afterStack, setAfterStack] = useState(/** @type {string[]} */ ([]))
  const [selected, setSelected] = useState(/** @type {Record<string, unknown> | null} */ (null))
  const [drawerOpen, setDrawerOpen] = useState(false)

  const afterId = afterStack.length ? afterStack[afterStack.length - 1] : ''

  const q = useQuery({
    queryKey: ['investigate', 'activity', hours, from, to, channel, verdict, search, hideNoise, afterId],
    queryFn: async () => {
      const params = new URLSearchParams({
        hours,
        limit: String(PAGE_SIZE),
        channel,
        exclude_noise: hideNoise ? 'true' : 'false',
      })
      if (verdict !== 'all') params.set('verdict', verdict)
      if (search.trim()) params.set('search', search.trim())
      if (afterId) params.set('after_id', afterId)
      if (from) params.set('from', from)
      if (to) params.set('to', to)
      const { data } = await api.get(`/api/dashboard/traffic-requests?${params}`)
      return data
    },
    // W4-H: helpdesk Activity needs ≥ 3 character identity search (server-enforced).
    enabled: !helpdeskOnly || search.trim().length >= 3,
    refetchInterval: afterStack.length === 0 ? 15_000 : false,
  })

  // W2-PF10 (finding 20): the server applies the filters (the same ones the CSV export states); the page shows
  // exactly its rows, so the count, the screen and the file agree.
  const rows = useMemo(() => q.data?.items ?? [], [q.data])
  const noiseFilter = String(q.data?.noise_filter || (hideNoise ? 'applied' : 'off'))

  const historyBlocked = q.isError && formatApiError(q.error).toLowerCase().includes('mongo')

  const setFilter = (key, value) => {
    const next = new URLSearchParams(searchParams)
    if (value === null || value === '') next.delete(key)
    else next.set(key, value)
    setAfterStack([])
    setSearchParams(next)
  }

  const setFilters = (entries) => {
    const next = new URLSearchParams(searchParams)
    for (const [key, value] of entries) {
      if (value === null || value === '') next.delete(key)
      else next.set(key, value)
    }
    setAfterStack([])
    setSearchParams(next)
  }

  const openRow = (row) => {
    setSelected(row)
    setDrawerOpen(true)
  }

  return (
    <div className="flex flex-col gap-5" data-testid="investigate-activity">
      <PageHead
        title={t('activity.title')}
        subtitle={t('activity.subtitle')}
        actions={
          !historyBlocked ? (
            !helpdeskOnly ? (
              <Button
                type="button"
                variant="secondary"
                disabled={!rows.length && !(q.data?.total > 0)}
                onClick={async () => {
                  const params = new URLSearchParams({
                    hours,
                    channel,
                    exclude_noise: hideNoise ? 'true' : 'false',
                  })
                  if (verdict !== 'all') params.set('verdict', verdict)
                  if (search.trim()) params.set('search', search.trim())
                  if (from) params.set('from', from)
                  if (to) params.set('to', to)
                  const { data } = await api.get(`/api/dashboard/traffic-requests/export?${params}`, {
                    responseType: 'blob',
                  })
                  const blob = data instanceof Blob ? data : new Blob([data], { type: 'text/csv' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = 'activity-export.csv'
                  a.click()
                  URL.revokeObjectURL(url)
                }}
              >
                {t('activity.export')}
              </Button>
            ) : null
          ) : null
        }
      />

      {helpdeskOnly && search.trim().length < 3 ? (
        <Notice
          tone="info"
          title={t('activity.helpdeskSearchRequiredTitle', {
            defaultValue: 'Search for a person, PC or IP',
          })}
        >
          {t('activity.helpdeskSearchRequired', {
            defaultValue:
              'Helpdesk can only see Activity for one search of at least 3 characters. Enter a person, PC or IP, then Apply.',
          })}
        </Notice>
      ) : null}

      {noiseFilter === 'off_for_search' ? (
        <Notice tone="info" title={t('activity.searchShowsNoiseTitle')}>
          {t('activity.searchShowsNoise')}
        </Notice>
      ) : null}

      {historyBlocked ? (
        <Notice tone="warning" title={t('activity.historyUnavailableTitle')}>
          {t('activity.historyUnavailableDetail')}
        </Notice>
      ) : null}

      <TableToolbar>
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            setFilter(ACTIVITY_SEARCH_PARAM, searchDraft.trim())
          }}
        >
          <FilterField
            id="activity-search"
            label={t('activity.searchLabel')}
            value={searchDraft}
            onChange={(e) => setSearchDraft(e.target.value)}
            placeholder={t('activity.searchPlaceholder')}
          />
          <Button type="submit" variant="secondary">
            {t('activity.searchApply')}
          </Button>
        </form>
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('activity.verdictFilters')}>
          {VERDICT_FILTERS.map((id) => (
            <FilterChip key={id} selected={verdict === id} onClick={() => setFilter('verdict', id)}>
              {t(`activity.verdict.${id}`)}
            </FilterChip>
          ))}
        </div>
        <CardFilters
          hours={hours}
          from={from}
          to={to}
          channel={channel}
          hideNoise={hideNoise}
          setFilter={setFilter}
          setFilters={setFilters}
          t={t}
        />
      </TableToolbar>

      {q.isPending ? (
        <TableSkeleton rows={8} columns={5} />
      ) : q.isError ? (
        <State kind="error" title={t('activity.loadError')}>
          {formatApiError(q.error)} · {t('activity.errorHint')}
        </State>
      ) : rows.length === 0 ? (
        <State kind="empty" title={t('activity.emptyTitle')}>
          {t('activity.emptyDetail')}
        </State>
      ) : (
        <Table>
          <TableFrame label={t('activity.title')}>
            <TableHead>
              <tr>
                <TableCell header>{t('activity.colTime')}</TableCell>
                <TableCell header>{t('activity.colPersonPc')}</TableCell>
                <TableCell header>{t('activity.colSite')}</TableCell>
                <TableCell header>{t('activity.colVerdict')}</TableCell>
                <TableCell header>{t('activity.colWhy')}</TableCell>
                <TableCell header className="w-10">
                  <span className="sr-only">{t('activity.colOpen')}</span>
                </TableCell>
              </tr>
            </TableHead>
            <tbody>
              {rows.map((row) => (
                <TableRow key={String(row.id)} selected={selected?.id === row.id}>
                  <TableCell className="whitespace-nowrap text-sm">{formatDateTime(row.timestamp, i18n.language)}</TableCell>
                  <TableCell className="max-w-[12rem] truncate text-sm">{personPcLabel(row, t)}</TableCell>
                  <TableCell host>
                    <button
                      type="button"
                      className="w-full text-start focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
                      onClick={() => openRow(row)}
                    >
                      <MonoText>{row.destination || row.url || '—'}</MonoText>
                    </button>
                  </TableCell>
                  <TableCell>
                    <Chip tone={verdictTone(row.action)}>{plainVerdictLabel(String(row.action || ''), t)}</Chip>
                  </TableCell>
                  <TableCell className="max-w-md text-sm text-ink-slate">{plainTrafficWhy(row, t)}</TableCell>
                  <TableCell>
                    <button
                      type="button"
                      className="rounded-md p-1 text-ink-slate hover:bg-panel-sunk focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
                      aria-label={t('activity.openWhy', { site: row.destination || row.url || '' })}
                      onClick={() => openRow(row)}
                    >
                      <ChevronRightIcon className="size-4" aria-hidden />
                    </button>
                  </TableCell>
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
          <TablePager
            from={rows.length ? 1 + afterStack.length * PAGE_SIZE : 0}
            to={afterStack.length * PAGE_SIZE + rows.length}
            total={Number(q.data?.total ?? rows.length)}
            note={t('activity.footer', {
              count: Number(q.data?.total ?? rows.length),
              noise:
                noiseFilter === 'applied'
                  ? t('activity.noiseHidden')
                  : noiseFilter === 'off_for_search'
                    ? t('activity.noiseShownForSearch')
                    : t('activity.noiseShown'),
            })}
            onPrevious={afterStack.length ? () => setAfterStack((s) => s.slice(0, -1)) : undefined}
            onNext={
              q.data?.has_more && q.data?.next_after_id
                ? () => setAfterStack((s) => [...s, String(q.data.next_after_id)])
                : undefined
            }
          />
        </Table>
      )}

      <Notice tone="info" title={t('activity.honestyTitle')}>
        {t('activity.honestyDetail')}
      </Notice>

      <WhyVerdictDrawer
        row={selected}
        open={drawerOpen}
        onClose={() => {
          setDrawerOpen(false)
          setSelected(null)
        }}
      />
    </div>
  )
}

/** @param {{ hours: string, from: string, to: string, channel: string, hideNoise: boolean, setFilter: (k: string, v: string) => void, setFilters: (entries: [string, string][]) => void, t: (k: string) => string }} props */
function CardFilters({ hours, from, to, channel, hideNoise, setFilter, setFilters, t }) {
  return (
    <div className="flex flex-wrap gap-3 text-sm">
      <label className="flex flex-col gap-1">
        <span className="text-ink-slate">{t('activity.period')}</span>
        <select
          className="rounded-md border border-seam bg-panel px-2 py-1.5"
          value={from || to ? 'custom' : hours}
          onChange={(e) => {
            const v = e.target.value
            if (v === 'custom') return
            setFilters([
              ['hours', v],
              ['from', ''],
              ['to', ''],
            ])
          }}
          aria-label={t('activity.period')}
        >
          {HOURS_OPTIONS.map((h) => (
            <option key={h} value={h}>
              {t(`activity.hours.${h}`)}
            </option>
          ))}
          <option value="custom">{t('activity.hours.custom')}</option>
        </select>
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-ink-slate">{t('activity.from')}</span>
        <input
          type="date"
          className="rounded-md border border-seam bg-panel px-2 py-1.5"
          value={from ? from.slice(0, 10) : ''}
          onChange={(e) => {
            const day = e.target.value
            setFilter('from', day ? `${day}T00:00:00Z` : '')
          }}
          aria-label={t('activity.from')}
        />
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-ink-slate">{t('activity.to')}</span>
        <input
          type="date"
          className="rounded-md border border-seam bg-panel px-2 py-1.5"
          value={to ? to.slice(0, 10) : ''}
          onChange={(e) => {
            const day = e.target.value
            setFilter('to', day ? `${day}T23:59:59Z` : '')
          }}
          aria-label={t('activity.to')}
        />
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-ink-slate">{t('activity.channel')}</span>
        <select
          className="rounded-md border border-seam bg-panel px-2 py-1.5"
          value={channel}
          onChange={(e) => setFilter('channel', e.target.value)}
          aria-label={t('activity.channel')}
        >
          {CHANNEL_OPTIONS.map((c) => (
            <option key={c} value={c}>
              {t(`activity.channel_${c}`)}
            </option>
          ))}
        </select>
      </label>
      <label className="flex items-center gap-2 self-end pb-1">
        <input
          type="checkbox"
          checked={hideNoise}
          onChange={(e) => setFilter('noise', e.target.checked ? '1' : '0')}
        />
        <span>{t('activity.hideNoise')}</span>
      </label>
    </div>
  )
}
