import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeftIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

export default function ComputerSoftwarePage() {
  const { t } = useTranslation('computers')
  const { deviceId } = useParams()
  const qc = useQueryClient()
  const toast = useToast()

  const q = useQuery({
    queryKey: ['admin', 'browsers', 'device', deviceId, 'software'],
    queryFn: async () => {
      const { data } = await api.get(`/admin/browsers/devices/${encodeURIComponent(deviceId)}/software`)
      return data
    },
    enabled: Boolean(deviceId),
  })

  const installMut = useMutation({
    mutationFn: async (browserId) => {
      const current = (q.data?.assigned || []).map((row) => row.id)
      const next = current.includes(browserId) ? current : [...current, browserId]
      const { data } = await api.put(`/admin/browsers/devices/${encodeURIComponent(deviceId)}/software`, {
        browser_ids: next,
      })
      return data
    },
    onSuccess: (data) => {
      qc.setQueryData(['admin', 'browsers', 'device', deviceId, 'software'], data)
      qc.invalidateQueries({ queryKey: ['admin', 'browsers'] })
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
      toast(t('software.assigned'))
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const items = q.data?.items ?? []

  return (
    <div className="flex flex-col gap-5">
      <Link
        to={deviceId ? `/computers/${encodeURIComponent(deviceId)}` : '/computers'}
        className="inline-flex items-center gap-1 text-sm text-ink-slate hover:text-ink"
      >
        <ArrowLeftIcon className="size-4" aria-hidden />
        {t('software.back')}
      </Link>
      <PageHead
        title={t('software.title', { host: q.data?.hostname || deviceId })}
        subtitle={t('software.subtitle')}
      />

      {q.isPending ? <TableSkeleton rows={4} columns={4} /> : null}
      {q.isError ? (
        <State kind="error" title={t('software.loadError')} onAction={() => q.refetch()} actionLabel={t('fleet.retry')}>
          {formatApiError(q.error)}
        </State>
      ) : null}

      {!q.isPending && !q.isError ? (
        <Table>
          <TableFrame label={t('software.tableLabel')}>
            <TableHead>
              <tr>
                <TableCell header>{t('software.colBrowser')}</TableCell>
                <TableCell header>{t('software.colInstalled')}</TableCell>
                <TableCell header>{t('software.colAppliance')}</TableCell>
                <TableCell header>{t('software.colStatus')}</TableCell>
                <TableCell header className="w-28">
                  <span className="sr-only">{t('software.colAction')}</span>
                </TableCell>
              </tr>
            </TableHead>
            <tbody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5}>
                    <State kind="empty" title={t('software.emptyTitle')}>
                      {t('software.emptyBody')}
                    </State>
                  </TableCell>
                </TableRow>
              ) : (
                items.map((row) => {
                  const browserId = row.id || row.browser_id
                  return (
                  <TableRow key={browserId}>
                    <TableCell>{row.name || row.browser || browserId}</TableCell>
                    <TableCell>
                      <MonoText>
                        {row.installed ? row.installed_version || t('software.present') : '—'}
                      </MonoText>
                    </TableCell>
                    <TableCell>
                      <MonoText>{row.available ? row.available_version || t('software.cached') : t('software.notCached')}</MonoText>
                    </TableCell>
                    <TableCell>{t(`software.status.${row.status}`, { defaultValue: row.status || '—' })}</TableCell>
                    <TableCell>
                      {row.available && !row.installed ? (
                        <Button type="button" variant="secondary" disabled={installMut.isPending} onClick={() => installMut.mutate(browserId)}>
                          {t('software.install')}
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                  )
                })
              )}
            </tbody>
          </TableFrame>
        </Table>
      ) : null}
    </div>
  )
}
