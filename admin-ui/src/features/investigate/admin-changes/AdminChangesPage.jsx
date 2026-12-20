import { Fragment, useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { Button } from '@/components/ksar/Button.jsx'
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
} from '@/components/ksar/Table.jsx'
import { AUDIT_VERIFY_PATH, summariseAuditVerify } from '@/features/audit/auditVerify.js'
import { plainActionLabel, TRAIL_ACTION_OPTIONS } from '@/features/audit/actionLabels.js'
import { useAuditLogs } from '@/features/audit/api/useAuditLogs.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const PAGE_SIZE = 100

function formatTs(iso, locale) {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString(locale, { timeZoneName: 'short' })
  } catch {
    return String(iso)
  }
}

function targetOf(entry) {
  const d = entry?.details && typeof entry.details === 'object' ? entry.details : {}
  for (const key of ['domain', 'name', 'rule_id', 'hostname', 'username', 'device_id', 'common_name']) {
    if (d[key]) return String(d[key])
  }
  if (Array.isArray(d.device_ids) && d.device_ids.length) return d.device_ids.join(',')
  return ''
}

export default function AdminChangesPage() {
  const { t, i18n } = useTranslation('investigate')
  const [searchParams] = useSearchParams()
  const urlQ = (searchParams.get('q') || '').trim().toLowerCase()
  const [actionType, setActionType] = useState('__all__')
  const [afterStack, setAfterStack] = useState(/** @type {number[]} */ ([]))
  const [expanded, setExpanded] = useState(/** @type {number | string | null} */ (null))
  const [verifyOn, setVerifyOn] = useState(false)

  const afterSeq = afterStack.length ? afterStack[afterStack.length - 1] : null
  const { data, isPending, isError, error, refetch, isFetching } = useAuditLogs({
    limit: PAGE_SIZE,
    afterSeq,
    action: actionType === '__all__' ? null : actionType,
  })

  const rows = useMemo(() => {
    let list = data?.entries ?? []
    if (urlQ) {
      list = list.filter((e) => {
        const hay = `${e.action} ${e.user_id} ${JSON.stringify(e.details ?? {})}`.toLowerCase()
        return hay.includes(urlQ)
      })
    }
    return list
  }, [data?.entries, urlQ])

  const verifyQ = useQuery({
    queryKey: ['admin', 'audit', 'verify', 'admin-changes'],
    queryFn: async () => (await api.get(AUDIT_VERIFY_PATH)).data,
    enabled: verifyOn,
    retry: false,
  })
  const verifySummary = summariseAuditVerify(verifyQ.data)

  useEffect(() => {
    setAfterStack([])
    setExpanded(null)
  }, [actionType, urlQ])

  const exportCsv = async () => {
    const params = new URLSearchParams()
    if (actionType !== '__all__') params.set('action', actionType)
    if (urlQ) params.set('target', urlQ)
    const { data: blob } = await api.get(`/admin/audit/export.csv?${params}`, { responseType: 'blob' })
    const file = blob instanceof Blob ? blob : new Blob([blob], { type: 'text/csv' })
    const url = URL.createObjectURL(file)
    const a = document.createElement('a')
    a.href = url
    a.download = 'admin-changes.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  const lastSeq = rows.length ? Number(rows[rows.length - 1]?.seq) : null
  const hasMore = rows.length >= PAGE_SIZE

  return (
    <div className="flex flex-col gap-5" data-testid="investigate-admin-changes">
      <PageHead
        title={t('adminChanges.title')}
        subtitle={t('adminChanges.subtitle')}
        actions={
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="secondary" onClick={() => setVerifyOn(true)} disabled={verifyQ.isFetching}>
              {t('adminChanges.checkTrail')}
            </Button>
            <Button type="button" variant="secondary" disabled={!rows.length && !hasMore} onClick={() => void exportCsv()}>
              {t('adminChanges.export')}
            </Button>
          </div>
        }
      />

      {verifyOn ? (
        <Notice
          tone={verifyQ.isError ? 'warning' : verifySummary.ok ? 'info' : 'warning'}
          title={t('adminChanges.verifyTitle')}
        >
          {verifyQ.isPending ? (
            t('adminChanges.verifyLoading')
          ) : verifyQ.isError ? (
            formatApiError(verifyQ.error)
          ) : (
            <span data-testid="admin-changes-verify">
              {/* W6-R (ruling L3141): an unsigned trail is "Not signed", never "Intact". */}
              {verifySummary.status === 'unsigned'
                ? `${t('adminChanges.verifyUnsigned')} ${t('adminChanges.verifyUnsignedTodo')}`
                : verifySummary.ok
                  ? t('adminChanges.verifyIntact', {
                      time: verifySummary.checkpointAt
                        ? formatTs(verifySummary.checkpointAt, i18n.language)
                        : t('adminChanges.verifyNoCheckpoint'),
                    })
                  : t('adminChanges.verifyBroken', { status: verifySummary.status })}
              {verifySummary.unsignedBeforeSeq != null && Number.isFinite(verifySummary.unsignedBeforeSeq) ? (
                <>
                  {' '}
                  {t('adminChanges.verifyUnsignedBefore', { seq: verifySummary.unsignedBeforeSeq })}
                </>
              ) : null}
            </span>
          )}
        </Notice>
      ) : null}

      <div className="flex flex-wrap gap-3">
        <label className="flex flex-col gap-1 text-sm">
          <span className="text-ink-slate">{t('adminChanges.actionType')}</span>
          <select
            className="rounded-md border border-seam bg-panel px-2 py-1.5"
            value={actionType}
            onChange={(e) => setActionType(e.target.value)}
          >
            {TRAIL_ACTION_OPTIONS.map((value) => (
              <option key={value} value={value}>
                {value === '__all__' ? t('adminChanges.actionAll') : plainActionLabel(value, t)}
              </option>
            ))}
          </select>
        </label>
        <Button type="button" variant="secondary" onClick={() => refetch()} disabled={isFetching}>
          {t('adminChanges.refresh')}
        </Button>
      </div>

      {isPending ? (
        <TableSkeleton rows={8} columns={5} />
      ) : isError ? (
        <State kind="error" title={t('adminChanges.loadError')}>
          {formatApiError(error)}
        </State>
      ) : rows.length === 0 ? (
        <State kind="empty" title={t('adminChanges.empty')} />
      ) : (
        <Table>
          <TableFrame label={t('adminChanges.title')}>
            <TableHead>
              <tr>
                <TableCell header>{t('adminChanges.colTime')}</TableCell>
                <TableCell header>{t('adminChanges.colAdmin')}</TableCell>
                <TableCell header>{t('adminChanges.colAction')}</TableCell>
                <TableCell header>{t('adminChanges.colTarget')}</TableCell>
                <TableCell header>{t('adminChanges.colDetails')}</TableCell>
              </tr>
            </TableHead>
            <tbody>
              {rows.map((entry) => {
                const key = entry.seq ?? entry.timestamp
                const open = expanded === key
                return (
                  <Fragment key={key}>
                    <TableRow>
                      <TableCell className="whitespace-nowrap text-sm">{formatTs(entry.timestamp, i18n.language)}</TableCell>
                      <TableCell>
                        <MonoText>{entry.user_id || '—'}</MonoText>
                      </TableCell>
                      <TableCell>
                        <span title={entry.action || ''}>{plainActionLabel(entry.action, t)}</span>
                      </TableCell>
                      <TableCell className="max-w-[10rem] truncate text-sm">{targetOf(entry) || '—'}</TableCell>
                      <TableCell>
                        <button
                          type="button"
                          className="text-sm text-petrol underline"
                          onClick={() => setExpanded(open ? null : key)}
                        >
                          {open ? t('adminChanges.hideDetail') : t('adminChanges.showDetail')}
                        </button>
                      </TableCell>
                    </TableRow>
                    {open ? (
                      <TableRow>
                        <TableCell colSpan={5} className="bg-panel-sunk text-xs text-ink-slate">
                          <pre className="whitespace-pre-wrap break-all font-mono">
                            {JSON.stringify(entry.details ?? {}, null, 2)}
                          </pre>
                          <div className="mt-2 flex flex-wrap gap-3">
                            <span>
                              {t('adminChanges.colFromWhere')}:{' '}
                              {(entry.details && entry.details.source_ip) || '—'}
                            </span>
                            <span>
                              {t('adminChanges.colChannel')}:{' '}
                              {(entry.details && entry.details.channel) || '—'}
                            </span>
                          </div>
                        </TableCell>
                      </TableRow>
                    ) : null}
                  </Fragment>
                )
              })}
            </tbody>
          </TableFrame>
          <TablePager
            from={rows.length ? 1 + afterStack.length * PAGE_SIZE : 0}
            to={afterStack.length * PAGE_SIZE + rows.length}
            total={afterStack.length * PAGE_SIZE + rows.length + (hasMore ? 1 : 0)}
            onPrevious={afterStack.length ? () => setAfterStack((s) => s.slice(0, -1)) : undefined}
            onNext={
              hasMore && lastSeq != null && Number.isFinite(lastSeq)
                ? () => setAfterStack((s) => [...s, lastSeq])
                : undefined
            }
          />
        </Table>
      )}
    </div>
  )
}
