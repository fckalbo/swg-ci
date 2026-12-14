import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { REPORTS_PATHS } from '@/features/reports/lib/redirects.js'
import { KSAR_SELECT_CLASS } from '@/features/reports/lib/selectClass.js'

const PERIODS = ['hourly', 'daily', 'weekly', 'monthly', 'yearly']
const WEEKDAYS = [0, 1, 2, 3, 4, 5, 6]

async function fetchCatalog() {
  const { data } = await api.get('/api/v1/reports/catalog')
  return data
}

async function fetchJobs() {
  const { data } = await api.get('/api/v1/reports/jobs', { params: { limit: 30 } })
  return data
}

async function fetchSchedules() {
  const { data } = await api.get('/api/v1/reports/schedules')
  return data
}

export default function ReportsPage() {
  const { t } = useTranslation('reports')
  const { isAdmin } = useAuth()
  const qc = useQueryClient()
  const toast = useToast()

  const catalogQ = useQuery({ queryKey: ['admin', 'reports', 'catalog'], queryFn: fetchCatalog })
  const jobsQ = useQuery({ queryKey: ['admin', 'reports', 'jobs'], queryFn: fetchJobs, refetchInterval: 15_000 })
  const schedulesQ = useQuery({
    queryKey: ['admin', 'reports', 'schedules'],
    queryFn: fetchSchedules,
    enabled: isAdmin,
  })

  const items = catalogQ.data?.items || []
  const retentionDays = catalogQ.data?.data_retention_days ?? 30
  const [reportId, setReportId] = useState('')
  const [period, setPeriod] = useState('daily')
  const [format, setFormat] = useState('csv')
  const [hourlyConfirm, setHourlyConfirm] = useState(false)
  const [emailEnabled, setEmailEnabled] = useState(false)
  const [recipients, setRecipients] = useState('')
  const [schedEnabled, setSchedEnabled] = useState(false)
  const [localTime, setLocalTime] = useState('08:00')
  const [weekday, setWeekday] = useState(0)

  const selected = useMemo(() => {
    if (reportId) return items.find((i) => i.report_id === reportId) || items[0]
    return items.find((i) => i.report_id === 'ops_brief') || items[0]
  }, [items, reportId])

  const effectiveReportId = selected?.report_id || reportId
  const hardBlocked = Boolean(selected?.period_hard_blocked?.[period])
  const allowedFormats = selected?.formats || ['csv', 'html', 'pdf']

  const jobs = jobsQ.data?.items || []
  const scheduleMap = useMemo(() => {
    const m = {}
    for (const s of schedulesQ.data?.items || []) {
      m[s.report_id] = s
    }
    return m
  }, [schedulesQ.data])

  useEffect(() => {
    if (!effectiveReportId) return
    const s = scheduleMap[effectiveReportId]
    if (!s) {
      setSchedEnabled(false)
      setEmailEnabled(false)
      setRecipients('')
      setHourlyConfirm(false)
      setLocalTime('08:00')
      setWeekday(0)
      const def = selected?.default_schedule_cadence
      if (def) setPeriod(def)
      const pref = (selected?.formats || []).includes('html') ? 'html' : (selected?.formats || ['csv'])[0]
      if (pref) setFormat(pref)
      return
    }
    setSchedEnabled(Boolean(s.enabled))
    setEmailEnabled(Boolean(s.email_enabled))
    setRecipients(Array.isArray(s.recipients) ? s.recipients.join(', ') : '')
    setHourlyConfirm(Boolean(s.hourly_email_confirmed))
    setLocalTime(s.local_time || '08:00')
    setWeekday(typeof s.weekday === 'number' ? s.weekday : 0)
    if (s.cadence || s.period) setPeriod(s.cadence || s.period)
    if (s.format && (selected?.formats || ['csv', 'html', 'pdf']).includes(s.format)) {
      setFormat(s.format)
    }
  }, [effectiveReportId, scheduleMap, selected])

  const runMut = useMutation({
    mutationFn: async () => {
      const { data } = await api.post('/api/v1/reports/jobs', {
        report_id: effectiveReportId,
        period,
        boundary: 'rolling',
        format,
      })
      return data
    },
    onSuccess: () => {
      toast(t('reports.runOk'))
      void qc.invalidateQueries({ queryKey: ['admin', 'reports', 'jobs'] })
    },
  })

  const schedMut = useMutation({
    mutationFn: async () => {
      const { data } = await api.put(`/api/v1/reports/schedules/${encodeURIComponent(effectiveReportId)}`, {
        enabled: schedEnabled,
        cadence: period,
        local_time: localTime,
        weekday,
        email_enabled: emailEnabled,
        recipients: recipients
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        hourly_email_confirmed: period === 'hourly' ? hourlyConfirm : false,
        format,
      })
      return data
    },
    onSuccess: () => {
      toast(t('reports.scheduleSaved'))
      void qc.invalidateQueries({ queryKey: ['admin', 'reports', 'schedules'] })
    },
  })

  const periodLabel = (p) => t(`reports.period_${p}`, { defaultValue: p })
  const formatLabel = (f) => t(`reports.format_${f}`, { defaultValue: String(f || '').toUpperCase() })
  const reportTitle = (id) => items.find((i) => i.report_id === id)?.title || id
  const plainCoverage = (raw) => {
    if (raw == null || raw === '') return '—'
    const key = `reports.coverage_${String(raw)}`
    const translated = t(key, { defaultValue: '' })
    if (translated && translated !== key) return translated
    return String(raw).replace(/_/g, ' ')
  }

  return (
    <StandardPage
      title={t('reports.title')}
      subtitle={t('reports.subtitle')}
      honesty={catalogQ.data?.honesty || t('reports.honesty')}
      notice={
        <Notice tone="info" title={t('reports.evidenceLinkTitle')}>
          {t('reports.evidenceLinkBody')}{' '}
          <Link className="text-petrol underline" to={REPORTS_PATHS.auditEvidence}>
            {t('reports.evidenceLink')}
          </Link>
        </Notice>
      }
    >
      {catalogQ.isPending ? <State kind="skeleton" title={t('reports.loadingCatalog')} /> : null}
      {catalogQ.isError ? (
        <State kind="error" title={t('reports.catalogError')}>
          {formatApiError(catalogQ.error)}
        </State>
      ) : null}

      {selected && !catalogQ.isPending ? (
        <article className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
          <header className="flex flex-col gap-1">
            <h2 className="text-base font-semibold text-ink">{t('reports.runTitle')}</h2>
            <p className="text-sm text-ink-slate">{selected.description}</p>
          </header>

          <div className="flex flex-wrap gap-4">
            <div className="flex min-w-[12rem] flex-col gap-1.5">
              <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-id">
                {t('reports.report')}
              </label>
              <select
                id="rpt-id"
                className={KSAR_SELECT_CLASS}
                value={effectiveReportId}
                onChange={(e) => {
                  setReportId(e.target.value)
                  const def = items.find((i) => i.report_id === e.target.value)?.default_schedule_cadence
                  if (def) setPeriod(def)
                }}
              >
                {items.map((it) => (
                  <option key={it.report_id} value={it.report_id}>
                    {it.title}
                    {it.licensed_feature ? ` · ${t('reports.licensed')}` : ''}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex min-w-[8rem] flex-col gap-1.5">
              <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-period">
                {t('reports.period')}
              </label>
              <select id="rpt-period" className={KSAR_SELECT_CLASS} value={period} onChange={(e) => setPeriod(e.target.value)}>
                {PERIODS.map((p) => (
                  <option key={p} value={p}>
                    {periodLabel(p)}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex min-w-[6rem] flex-col gap-1.5">
              <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-format">
                {t('reports.format')}
              </label>
              <select id="rpt-format" className={KSAR_SELECT_CLASS} value={format} onChange={(e) => setFormat(e.target.value)}>
                {allowedFormats.map((f) => (
                  <option key={f} value={f}>
                    {formatLabel(f)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {hardBlocked ? (
            <Notice tone="warning" title={t('reports.hardBlockTitle')}>
              {t('reports.hardBlockBody', { period: periodLabel(period), days: retentionDays })}
            </Notice>
          ) : null}

          {isAdmin ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" disabled={hardBlocked || runMut.isPending || !effectiveReportId} onClick={() => runMut.mutate()}>
                {runMut.isPending ? t('reports.running') : t('reports.runNow')}
              </Button>
              {runMut.isError ? <span className="text-sm text-block">{formatApiError(runMut.error)}</span> : null}
            </div>
          ) : (
            <Notice tone="info" title={t('reports.viewOnlyTitle')}>
              {t('reports.viewOnlyBody')}
            </Notice>
          )}

          {isAdmin ? (
            <div className="border-t border-seam pt-4">
              <h3 className="text-sm font-semibold text-ink">{t('reports.scheduleTitle')}</h3>
              <p className="mt-1 text-xs text-ink-slate">
                {t('reports.scheduleHint')}{' '}
                {scheduleMap[effectiveReportId]
                  ? t('reports.scheduleCurrent', {
                      cadence: periodLabel(scheduleMap[effectiveReportId].cadence || period),
                      enabled: scheduleMap[effectiveReportId].enabled ? t('reports.on') : t('reports.off'),
                    })
                  : t('reports.scheduleNone')}
              </p>
              {hardBlocked ? (
                <div className="mt-2">
                  <Notice tone="warning" title={t('reports.scheduleBlockedTitle')}>
                    {t('reports.hardBlockBody', { period: periodLabel(period), days: retentionDays })}
                  </Notice>
                </div>
              ) : null}
              <div className="mt-3 flex flex-wrap items-end gap-3">
                <label className="flex items-center gap-2 text-sm text-ink">
                  <input type="checkbox" checked={schedEnabled} onChange={(e) => setSchedEnabled(e.target.checked)} />
                  {t('reports.scheduleEnable')}
                </label>
                <div className="flex flex-col gap-1.5">
                  <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-time">
                    {t('reports.localTime')}
                  </label>
                  <input
                    id="rpt-time"
                    className="w-[7.5rem] rounded-md border border-seam-strong bg-panel px-3 py-[9px] text-sm font-mono"
                    value={localTime}
                    onChange={(e) => setLocalTime(e.target.value)}
                    disabled={period === 'hourly'}
                  />
                </div>
                {period === 'weekly' ? (
                  <div className="flex flex-col gap-1.5">
                    <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-weekday">
                      {t('reports.weekday')}
                    </label>
                    <select
                      id="rpt-weekday"
                      className={KSAR_SELECT_CLASS}
                      value={String(weekday)}
                      onChange={(e) => setWeekday(Number(e.target.value))}
                    >
                      {WEEKDAYS.map((d) => (
                        <option key={d} value={String(d)}>
                          {t(`reports.weekday_${d}`)}
                        </option>
                      ))}
                    </select>
                  </div>
                ) : null}
                <label className="flex items-center gap-2 text-sm text-ink">
                  <input type="checkbox" checked={emailEnabled} onChange={(e) => setEmailEnabled(e.target.checked)} />
                  {t('reports.emailEnable')}
                </label>
                {period === 'hourly' && emailEnabled ? (
                  <label className="flex items-center gap-2 text-sm text-ink">
                    <input type="checkbox" checked={hourlyConfirm} onChange={(e) => setHourlyConfirm(e.target.checked)} />
                    {t('reports.hourlyConfirm')}
                  </label>
                ) : null}
                <div className="flex min-w-[14rem] flex-col gap-1.5">
                  <label className="text-[0.8125rem] font-medium text-ink" htmlFor="rpt-rcpt">
                    {t('reports.recipients')}
                  </label>
                  <input
                    id="rpt-rcpt"
                    className="rounded-md border border-seam-strong bg-panel px-3 py-[9px] text-sm"
                    value={recipients}
                    onChange={(e) => setRecipients(e.target.value)}
                    disabled={!emailEnabled}
                    placeholder={t('reports.recipientsPlaceholder')}
                  />
                </div>
                <Button type="button" variant="secondary" disabled={hardBlocked || schedMut.isPending} onClick={() => schedMut.mutate()}>
                  {schedMut.isPending ? t('reports.saving') : t('reports.saveSchedule')}
                </Button>
              </div>
              {schedMut.isError ? <p className="mt-2 text-sm text-block">{formatApiError(schedMut.error)}</p> : null}
              <p className="mt-2 text-xs text-ink-slate">{t('reports.emailHonesty')}</p>
            </div>
          ) : null}
        </article>
      ) : null}

      <article className="rounded-lg border border-seam bg-panel p-4">
        <header className="mb-3 flex flex-col gap-1">
          <h2 className="text-base font-semibold text-ink">{t('reports.historyTitle')}</h2>
          <p className="text-sm text-ink-slate">{t('reports.historyHint')}</p>
        </header>
        {jobsQ.isPending ? <State kind="skeleton" title={t('reports.historyLoading')} /> : null}
        {jobs.length === 0 && !jobsQ.isPending ? (
          <State kind="empty" title={t('reports.historyEmpty')} />
        ) : (
          <Table>
            <TableFrame label={t('reports.historyTitle')}>
              <TableHead>
                <tr>
                  <TableCell header>{t('reports.colReport')}</TableCell>
                  <TableCell header>{t('reports.colCoverage')}</TableCell>
                  <TableCell header className="text-end">
                    {t('reports.colDownload')}
                  </TableCell>
                </tr>
              </TableHead>
              <tbody>
                {jobs.map((j) => (
                  <TableRow key={j.job_id}>
                    <TableCell>
                      <div className="font-medium text-ink">
                        {reportTitle(j.report_id)} · {periodLabel(j.period)} · {formatLabel(j.format)}
                      </div>
                      <div className="font-mono text-xs text-ink-slate">
                        {j.manifest?.from_iso || j.from_ts} → {j.manifest?.to_iso || j.to_ts}
                      </div>
                    </TableCell>
                    <TableCell className="text-ink-slate">{plainCoverage(j.coverage)}</TableCell>
                    <TableCell className="text-end">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={async () => {
                          const { data } = await api.get(
                            `/api/v1/reports/jobs/${encodeURIComponent(j.job_id)}/download`,
                            { responseType: 'blob' },
                          )
                          const url = URL.createObjectURL(data)
                          const a = document.createElement('a')
                          a.href = url
                          a.download = j.filename || `${j.job_id}.bin`
                          a.click()
                          URL.revokeObjectURL(url)
                        }}
                      >
                        {t('reports.download')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          </Table>
        )}
      </article>
    </StandardPage>
  )
}
