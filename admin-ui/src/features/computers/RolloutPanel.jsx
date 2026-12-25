import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { formatRelativeHeartbeat } from './lib/formatRelative.js'

const PAGE_SIZE = 50

/**
 * P10 — per-PC roll-out view. Only states the appliance can observe.
 */
export default function RolloutPanel() {
  const { t, i18n } = useTranslation('computers')
  const [page, setPage] = useState(1)

  const q = useQuery({
    queryKey: ['admin-endpoints-rollout', page],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints/rollout', {
        params: { page, page_size: PAGE_SIZE },
      })
      return data
    },
  })

  const summary = q.data?.summary
  const directoryOk = q.data?.directory?.ok !== false
  const header = useMemo(() => {
    if (!summary) return ''
    if (summary.directory_total == null) {
      return t('rollout.headerPartial', {
        enrolled: summary.enrolled ?? 0,
        refused: summary.refused ?? 0,
      })
    }
    return t('rollout.header', {
      enrolled: summary.enrolled ?? 0,
      total: summary.directory_total ?? 0,
      waiting: summary.never_seen ?? 0,
    })
  }, [summary, t])

  const totalPages = Math.max(1, Math.ceil((q.data?.total ?? 0) / (q.data?.page_size || PAGE_SIZE)))

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h2 className="text-base font-semibold text-ink">{t('rollout.title')}</h2>
        <p className="mt-1 text-sm text-ink-slate">{t('rollout.subtitle')}</p>
      </div>

      {header ? <p className="text-sm text-ink">{header}</p> : null}
      <p className="text-xs text-ink-slate">{t('rollout.legendNoInstall')}</p>

      {!directoryOk ? (
        <Notice tone="warning" title={t('rollout.directoryUnavailableTitle')}>
          {q.data?.directory?.error === 'directory_policy_unreadable'
            ? t('rollout.directoryPolicyUnreadable')
            : t('rollout.directoryUnavailable')}
        </Notice>
      ) : null}

      {q.isPending ? <TableSkeleton rows={6} columns={5} /> : null}
      {q.isError ? (
        <State kind="error" title={t('rollout.loadError')} onAction={() => q.refetch()} actionLabel={t('fleet.retry')}>
          {formatApiError(q.error)}
        </State>
      ) : null}
      {!q.isPending && !q.isError && (q.data?.items?.length ?? 0) === 0 ? (
        <State kind="empty" title={t('rollout.emptyTitle')}>
          {t('rollout.emptyBody')}
        </State>
      ) : null}

      {!q.isPending && !q.isError && (q.data?.items?.length ?? 0) > 0 ? (
        <>
          <Table>
            <TableFrame label={t('rollout.title')}>
              <TableHead>
                <tr>
                  <TableCell header>{t('rollout.cols.pc')}</TableCell>
                  <TableCell header>{t('rollout.cols.ou')}</TableCell>
                  <TableCell header>{t('rollout.cols.state')}</TableCell>
                  <TableCell header>{t('rollout.cols.since')}</TableCell>
                  <TableCell header>{t('rollout.cols.reason')}</TableCell>
                </tr>
              </TableHead>
              <tbody>
                {(q.data?.items ?? []).map((row) => (
                  <TableRow key={`${row.hostname}-${row.state}`}>
                    <TableCell>
                      <MonoText>{row.hostname}</MonoText>
                    </TableCell>
                    <TableCell className="text-sm text-ink-slate">{row.ou || '—'}</TableCell>
                    <TableCell className="text-sm">
                      {row.state === 'enrolled'
                        ? t('rollout.state.enrolled')
                        : row.state === 'refused'
                          ? t('rollout.state.refused')
                          : t('rollout.state.neverSeen')}
                    </TableCell>
                    <TableCell className="text-sm text-ink-slate">
                      {row.since || row.last_seen
                        ? formatRelativeHeartbeat(row.since || row.last_seen, i18n.language)
                        : '—'}
                    </TableCell>
                    <TableCell className="text-sm text-ink-slate">
                      {row.state === 'refused' && row.reason
                        ? t(`rollout.reason.${row.reason}`, { defaultValue: row.reason })
                        : '—'}
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          </Table>
          <TablePager
            from={(page - 1) * PAGE_SIZE + 1}
            to={(page - 1) * PAGE_SIZE + (q.data?.items?.length ?? 0)}
            total={q.data?.total ?? 0}
            onPrevious={page > 1 ? () => setPage((p) => p - 1) : undefined}
            onNext={page < totalPages ? () => setPage((p) => p + 1) : undefined}
          />
        </>
      ) : null}
    </div>
  )
}
