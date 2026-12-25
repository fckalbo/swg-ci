import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { FilterChip } from '@/components/ksar/FilterChip.jsx'
import { FilterField } from '@/components/ksar/FilterField.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow, TableSkeleton, TableToolbar } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import {
  acknowledgeLogs,
  deleteLogsRange,
  downloadLogsExport,
  getLogAcknowledgments,
  getLogServices,
  getLokiStats,
  queryLogs,
} from '@/shared/lib/logsApi.js'
import { logStoreOffByChoice, OWN_MONITORING_PATH } from '../settings/ownMonitoringView.js'
import { formatLogLine } from './formatLogLine.js'
import { canQueryLogs, logServiceGroupKey, normalizeLogServiceList, pickDefaultLogService } from './logGroups.js'

const WINDOW_OPTIONS = [15, 60, 360, 1440]

function windowBounds(minutes) {
  const end = new Date()
  const start = new Date(end.getTime() - minutes * 60_000)
  return { start: start.toISOString(), end: end.toISOString() }
}

/**
 * L01–L05 Logs — Ksar layout; auditors may read/ack only.
 * @param {{ embedded?: boolean }} props
 */
export default function LogsPage({ embedded = false }) {
  const { t } = useTranslation()
  const { isSuperadmin, isAdmin } = useAuth()
  const { isModuleOn, ready: editionReady, data: editionData } = useEdition()
  const toast = useToast()
  const qc = useQueryClient()
  const [service, setService] = useState('')
  const [search, setSearch] = useState('')
  const [errorsOnly, setErrorsOnly] = useState(true)
  const [minutes, setMinutes] = useState(60)
  const [deleteOpen, setDeleteOpen] = useState(false)

  const obsFull = editionReady ? isModuleOn('obs_full') : true
  const servicesQ = useQuery({
    queryKey: ['logs', 'services'],
    queryFn: getLogServices,
    retry: false,
    enabled: obsFull,
  })
  const lokiQ = useQuery({
    queryKey: ['logs', 'loki', 'stats'],
    queryFn: getLokiStats,
    retry: false,
    enabled: obsFull,
  })
  const services = useMemo(() => normalizeLogServiceList(servicesQ.data), [servicesQ.data])
  const selectedService = pickDefaultLogService(services, service)
  const allowQuery = obsFull && canQueryLogs(selectedService) && services.includes(selectedService)

  const logsQ = useQuery({
    queryKey: ['logs', 'query', selectedService, search, errorsOnly, minutes],
    queryFn: () =>
      queryLogs({
        service: selectedService,
        search: search || undefined,
        minutes,
        limit: 200,
        errorsOnly,
      }),
    enabled: allowQuery,
    retry: false,
  })

  const ackQ = useQuery({
    queryKey: ['logs', 'ack', selectedService, minutes],
    queryFn: () => getLogAcknowledgments({ service: selectedService, minutes }),
    enabled: allowQuery,
  })

  const ackMut = useMutation({
    mutationFn: () => {
      const { start, end } = windowBounds(minutes)
      return acknowledgeLogs({
        service: selectedService,
        start_time: start,
        end_time: end,
        note: 'reviewed in admin ui',
      })
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['logs', 'ack'] })
      toast(t('logs.savedAck'))
    },
    onError: (err) => toast(t('logs.saveFailed', { detail: formatApiError(err) })),
  })

  const deleteMut = useMutation({
    mutationFn: () => {
      const { start, end } = windowBounds(minutes)
      return deleteLogsRange({ service: selectedService, start_time: start, end_time: end })
    },
    onSuccess: () => {
      setDeleteOpen(false)
      qc.invalidateQueries({ queryKey: ['logs', 'query'] })
      toast(t('logs.deleteQueued'))
    },
    onError: (err) => toast(t('logs.saveFailed', { detail: formatApiError(err) })),
  })

  const exportMut = useMutation({
    mutationFn: () =>
      downloadLogsExport({
        service: selectedService,
        search: search || undefined,
        minutes,
      }),
    onSuccess: (r) => toast(r.truncated ? t('logs.exportTruncated') : t('logs.exportDone')),
    onError: (err) => toast(t('logs.saveFailed', { detail: formatApiError(err) })),
  })

  const lines = Array.isArray(logsQ.data?.lines) ? logsQ.data.lines : []
  const formatted = lines.map((line, i) => ({ id: i, ...formatLogLine(line) }))

  const byGroup = useMemo(() => {
    const map = new Map()
    for (const name of services) {
      const key = logServiceGroupKey(name)
      if (!map.has(key)) map.set(key, [])
      map.get(key).push(name)
    }
    return map
  }, [services])

  if (editionReady && !obsFull) {
    // W9-6: obs_full off while "Use my monitoring" is on is the customer's choice, not the edition.
    const absent = logStoreOffByChoice(editionData) ? (
      <Notice
        tone="info"
        title={t('ownMonitoring.logs.offTitle')}
        action={
          <Link to={OWN_MONITORING_PATH} className="text-sm font-medium text-petrol underline">
            {t('ownMonitoring.health.open')}
          </Link>
        }
      >
        {t('ownMonitoring.logs.offBody')}
      </Notice>
    ) : (
      <Notice tone="info" title={t('logs.notInEditionTitle', { defaultValue: 'Log store not in this edition' })}>
        {t('logs.notInEditionBody', {
          defaultValue: 'The log store is not part of this edition. Use the support bundle.',
        })}
      </Notice>
    )
    const actionsOff = (
      <div className="mt-4 flex flex-wrap gap-2">
        <Button type="button" variant="secondary" disabled>
          {t('logs.downloadCsv')}
        </Button>
        <Button type="button" variant="secondary" disabled>
          {t('logs.markReviewed')}
        </Button>
      </div>
    )
    if (embedded) {
      return (
        <div className="flex flex-col gap-5">
          {absent}
          {actionsOff}
        </div>
      )
    }
    return (
      <StandardPage title={t('logsPage.title')} subtitle={t('logsPage.subtitle')} honesty={t('logsPage.honesty')}>
        {absent}
        {actionsOff}
      </StandardPage>
    )
  }

  const body = (
    <div className="flex flex-col gap-5">
      {lokiQ.isError ? (
        <Notice tone="warning" title={t('logs.lokiDownTitle')}>
          {t('logs.lokiDownBody')}
        </Notice>
      ) : null}

      <section className="rounded-lg border border-seam bg-panel p-4">
        <TableToolbar>
          <div className="flex flex-wrap gap-2">
            {[...byGroup.entries()].map(([groupKey, names]) => (
              <FilterChip
                key={groupKey}
                selected={names.includes(selectedService)}
                onClick={() => setService(names[0] || '')}
              >
                {t(`logs.groups.${groupKey}`)}
              </FilterChip>
            ))}
          </div>
          <FilterField
            label={t('logs.search')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('logs.searchPlaceholder')}
          />
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-sm text-ink-slate" htmlFor="logs-window">
              {t('logs.timeWindow')}
            </label>
            <select
              id="logs-window"
              className="rounded-md border border-seam-strong bg-panel px-2 py-2 text-sm text-ink"
              value={minutes}
              onChange={(e) => setMinutes(Number(e.target.value))}
            >
              {WINDOW_OPTIONS.map((m) => (
                <option key={m} value={m}>
                  {t(`logs.window${m}`)}
                </option>
              ))}
            </select>
            <FilterChip selected={errorsOnly} onClick={() => setErrorsOnly((v) => !v)}>
              {t('logs.errorsOnly')}
            </FilterChip>
          </div>
        </TableToolbar>

        <div className="mt-3 flex flex-wrap gap-2">
          <label className="text-sm text-ink-slate" htmlFor="logs-svc">
            {t('logs.service')}
          </label>
          <select
            id="logs-svc"
            className="min-w-[16rem] rounded-md border border-seam-strong bg-panel px-2 py-2 text-sm text-ink"
            value={selectedService}
            onChange={(e) => setService(e.target.value)}
          >
            {services.map((name) => (
              <option key={name} value={name}>
                {t(`logs.groups.${logServiceGroupKey(name)}`)} · {name}
              </option>
            ))}
          </select>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <Button type="button" variant="secondary" disabled={!allowQuery || exportMut.isPending} onClick={() => exportMut.mutate()}>
            {t('logs.downloadCsv')}
          </Button>
          <Button type="button" variant="secondary" disabled={!allowQuery || ackMut.isPending} onClick={() => ackMut.mutate()}>
            {t('logs.markReviewed')}
          </Button>
          {isSuperadmin ? (
            <Button type="button" variant="danger" disabled={!allowQuery} onClick={() => setDeleteOpen(true)}>
              {t('logs.deleteRange')}
            </Button>
          ) : !isAdmin ? (
            <Notice tone="viewOnly">{t('logs.auditorNoDelete')}</Notice>
          ) : null}
        </div>
      </section>

      {servicesQ.isPending || (allowQuery && logsQ.isPending) ? <TableSkeleton rows={6} columns={2} /> : null}
      {servicesQ.isError ? (
        <State kind="error" title={t('logs.loadError')}>
          {formatApiError(servicesQ.error)}
        </State>
      ) : null}
      {logsQ.isError ? (
        <State kind="error" title={t('logs.loadError')}>
          {formatApiError(logsQ.error)}
        </State>
      ) : null}

      {!logsQ.isPending && !logsQ.isError && formatted.length === 0 && allowQuery ? (
        <State kind="empty" title={t('logs.emptyTitle')}>
          <Button type="button" variant="secondary" onClick={() => setMinutes(1440)}>
            {t('logs.emptyHint24h')}
          </Button>
        </State>
      ) : null}

      {formatted.length > 0 ? (
        <TableFrame label={t('logs.tableLabel')}>
          <TableHead>
            <tr>
              <TableCell header className="w-44">
                {t('logs.colTime')}
              </TableCell>
              <TableCell header>{t('logs.colMessage')}</TableCell>
            </tr>
          </TableHead>
          <tbody>
            {formatted.map((row) => (
              <TableRow key={row.id}>
                <TableCell>
                  <MonoText className="text-xs">{row.ts || t('common.emptyValue')}</MonoText>
                </TableCell>
                <TableCell className="text-sm">{row.message}</TableCell>
              </TableRow>
            ))}
          </tbody>
        </TableFrame>
      ) : null}

      {ackQ.data?.length ? (
        <p className="text-sm text-ink-slate">{t('logs.ackCount', { count: ackQ.data.length })}</p>
      ) : null}

      <Dialog
        open={deleteOpen}
        danger
        title={t('logs.deleteTitle')}
        description={t('logs.deleteBody')}
        confirmText="DELETE"
        confirmLabel={deleteMut.isPending ? t('logs.deleting') : t('logs.confirmDelete')}
        confirmDisabled={deleteMut.isPending}
        onClose={() => setDeleteOpen(false)}
        onConfirm={() => deleteMut.mutate()}
      />
    </div>
  )

  if (embedded) return body
  return (
    <StandardPage title={t('logsPage.title')} subtitle={t('logsPage.subtitle')} honesty={t('logsPage.honesty')}>
      {body}
    </StandardPage>
  )
}
