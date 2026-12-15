import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { ChevronRightIcon, LaptopIcon, PlusIcon } from 'lucide-react'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { FilterField } from '@/components/ksar/FilterField.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Tabs } from '@/components/ksar/Tabs.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow, TableSkeleton, TableToolbar } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { SectionBoundary } from '@/features/overview/components/SectionBoundary.jsx'
import { useNetworkCapabilities } from '@/features/network/hooks/useNetworkCapabilities.js'
import { getNetworkStatus } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import AddComputersDialog from './AddComputersDialog.jsx'
import ComputerDetailDrawer from './ComputerDetailDrawer.jsx'
import DownloadAgentButton from './DownloadAgentButton.jsx'
import RolloutPanel from './RolloutPanel.jsx'
import { assertArchiveOnlyIds, duplicateHostnameKeys, normalizeHostKey } from './lib/endpointRegistry.js'
import {
  filterByHealth,
  fleetHealthCounts,
  isCaReenrolNeeded,
  isOldCertificate,
  pathStatus,
  sortProblemsFirst,
} from './lib/fleetHealth.js'
import { formatRelativeHeartbeat } from './lib/formatRelative.js'
import { parseUtilization } from './lib/utilization.js'

const PAGE_SIZE = 10

function pathChipTone(status) {
  if (status === 'offPath') return 'block'
  if (status === 'silent' || status === 'controlUnreachable') return 'safe'
  return 'allow'
}

function certChipTone(row) {
  return isCaReenrolNeeded(row) || isOldCertificate(row) ? 'safe' : 'allow'
}

export default function ComputersFleetPage() {
  const { t, i18n } = useTranslation('computers')
  const { deviceId } = useParams()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const toast = useToast()
  const qc = useQueryClient()
  // Enrolment codes and the bundle download need `admin`: other roles get no dead buttons.
  const { isSuperadmin, isAdmin } = useAuth()
  const canEnrol = Boolean(isAdmin)

  const [registryView, setRegistryView] = useState('live')
  const [healthFilter, setHealthFilter] = useState(null)
  const [filter, setFilter] = useState(() => searchParams.get('q') || '')
  const [page, setPage] = useState(1)
  const [addOpen, setAddOpen] = useState(false)
  const [selectedIds, setSelectedIds] = useState(() => new Set())
  const [pendingDeleteRow, setPendingDeleteRow] = useState(null)
  const [pendingClear, setPendingClear] = useState(false)

  const capsQ = useNetworkCapabilities({ enabled: isSuperadmin })
  const hostManageable = Boolean(capsQ.data?.host_network_manageable)
  const networkQ = useQuery({
    queryKey: ['admin', 'network', 'status'],
    queryFn: () => getNetworkStatus(),
    enabled: isSuperadmin && hostManageable,
  })
  const networkBlocked =
    hostManageable && networkQ.data?.setup_required !== false && networkQ.data?.state !== 'CONFIGURED' && !networkQ.isLoading

  const liveQ = useQuery({
    queryKey: ['admin-endpoints', 'live'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints', { params: { status: 'live' } })
      return data
    },
  })

  const listQ = useQuery({
    queryKey: ['admin-endpoints', registryView === 'rollout' ? 'live' : registryView],
    queryFn: async () => {
      const status = registryView === 'rollout' ? 'live' : registryView
      const { data } = await api.get('/admin/endpoints', { params: { status } })
      return data
    },
    enabled: registryView !== 'rollout',
  })

  const deleteMut = useMutation({
    mutationFn: async (deviceIdToDelete) => {
      const { data } = await api.delete(`/admin/endpoints/${deviceIdToDelete}`)
      return data
    },
    onSuccess: () => {
      toast(t('archive.deleted'))
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const clearMut = useMutation({
    mutationFn: async (deviceIds) => {
      assertArchiveOnlyIds(deviceIds, listQ.data?.items ?? [])
      const { data } = await api.post('/admin/endpoints/delete', { device_ids: deviceIds })
      return data
    },
    onSuccess: (data) => {
      toast(t('archive.cleared', { count: data?.deleted ?? 0 }))
      setSelectedIds(new Set())
      qc.invalidateQueries({ queryKey: ['admin-endpoints'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const archiveQ = useQuery({
    queryKey: ['admin-endpoints', 'archive', 'count'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints', { params: { status: 'archive' } })
      return data
    },
  })

  const allItems = useMemo(() => listQ.data?.items ?? [], [listQ.data])
  const util = useMemo(() => parseUtilization(listQ.data), [listQ.data])
  const dupKeys = useMemo(() => duplicateHostnameKeys(registryView === 'live' ? allItems : []), [allItems, registryView])

  const processed = useMemo(() => {
    const now = Date.now()
    let rows = registryView === 'live' ? sortProblemsFirst(allItems, now) : allItems
  rows = filterByHealth(rows, { now, healthFilter: registryView === 'live' ? healthFilter : null })
    const fq = filter.trim().toLowerCase()
    if (fq) {
      rows = rows.filter((row) =>
        [row.hostname, row.device_id, row.ad_computer_name, row.user, row.upn, row.last_ip, row.client_ip]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(fq)),
      )
    }
    return rows
  }, [allItems, filter, healthFilter, registryView])

  const liveItems = useMemo(() => liveQ.data?.items ?? [], [liveQ.data])
  const health = useMemo(() => fleetHealthCounts(liveItems), [liveItems])

  const pageItems = processed.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  const totalPages = Math.max(1, Math.ceil(processed.length / PAGE_SIZE))

  useEffect(() => setPage(1), [registryView, healthFilter, filter])
  useEffect(() => {
    if (page > totalPages) setPage(totalPages)
  }, [page, totalPages])

  const activeRow = useMemo(() => {
    if (!deviceId) return null
    return allItems.find((row) => row.device_id === deviceId) || null
  }, [allItems, deviceId])

  const closeDrawer = () => navigate(registryView === 'archive' ? '/computers?tab=archive' : '/computers')

  const tabs = [
    { id: 'live', label: t('tabs.inUse', { count: liveItems.length }) },
    { id: 'archive', label: t('tabs.archive', { count: archiveQ.data?.items?.length ?? 0 }) },
    ...(canEnrol ? [{ id: 'rollout', label: t('rollout.tab') }] : []),
  ]


  return (
    <div className="flex flex-col gap-5">
      <PageHead
        title={t('fleet.title')}
        subtitle={t('fleet.subtitle')}
        actions={
          canEnrol ? (
            <div className="flex flex-wrap items-start gap-2">
              <DownloadAgentButton variant="secondary" />
              <Button type="button" variant="primary" disabled={networkBlocked} onClick={() => setAddOpen(true)}>
                <PlusIcon className="size-4" aria-hidden />
                {t('fleet.add')}
              </Button>
            </div>
          ) : null
        }
      />

      {networkBlocked ? (
        <Notice tone="warning" title={t('fleet.networkNotReadyTitle')}>
          {t('fleet.networkNotReadyBody')}
        </Notice>
      ) : null}

      <SectionBoundary label={t('fleet.healthLabel')}>
        <section
          aria-label={t('fleet.healthLabel')}
          className={`grid gap-2 sm:grid-cols-2 ${health.controlUnreachable.length ? 'lg:grid-cols-6' : 'lg:grid-cols-5'}`}
        >
          <HealthStat
            title={t('health.onPath')}
            primary={t('health.onPathCount', { on: health.onPath, total: health.total })}
            selected={healthFilter === 'onPath'}
            onClick={() => setHealthFilter(healthFilter === 'onPath' ? null : 'onPath')}
            tone="allow"
          />
          <HealthStat
            title={t('health.silent')}
            primary={String(health.silent.length)}
            hint={health.silent.slice(0, 2).map((r) => r.hostname).filter(Boolean).join(', ')}
            selected={healthFilter === 'silent'}
            onClick={() => setHealthFilter(healthFilter === 'silent' ? null : 'silent')}
            tone="safe"
          />
          <HealthStat
            title={t('health.offPath')}
            primary={String(health.offPath.length)}
            hint={health.offPath[0]?.hostname ? t('health.offPathHint', { host: health.offPath[0].hostname }) : ''}
            selected={healthFilter === 'offPath'}
            onClick={() => setHealthFilter(healthFilter === 'offPath' ? null : 'offPath')}
            tone="block"
          />
          {health.controlUnreachable.length ? (
            <HealthStat
              title={t('health.controlUnreachable')}
              primary={String(health.controlUnreachable.length)}
              hint={t('health.controlUnreachableHint', { host: health.controlUnreachable[0]?.hostname || health.controlUnreachable[0]?.device_id || '' })}
              selected={healthFilter === 'controlUnreachable'}
              onClick={() => setHealthFilter(healthFilter === 'controlUnreachable' ? null : 'controlUnreachable')}
              tone="safe"
            />
          ) : null}
          <HealthStat
            title={t('health.oldCert')}
            primary={String(health.oldCert.length)}
            hint={t('health.oldCertHint')}
            selected={healthFilter === 'oldCert'}
            onClick={() => setHealthFilter(healthFilter === 'oldCert' ? null : 'oldCert')}
            tone="safe"
          />
          <HealthStat
            title={t('health.seats')}
            primary={util.available ? `${util.active} / ${util.max}` : t('health.seatsUnavailable')}
            hint={util.available ? t('health.seatsLeft', { left: util.left }) : undefined}
            selected={false}
            onClick={() => {}}
            tone="neutral"
            disabled
          />
        </section>
      </SectionBoundary>

      <Tabs
        label={t('tabs.label')}
        tabs={tabs}
        value={registryView}
        onChange={(id) => {
          setRegistryView(id)
          setHealthFilter(null)
          setSelectedIds(new Set())
        }}
      />

      {registryView === 'rollout' ? <RolloutPanel /> : null}

      {registryView !== 'rollout' ? (
      <TableToolbar className="justify-end">
        <FilterField
          label={t('fleet.search')}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={t('fleet.searchPlaceholder')}
        />
      </TableToolbar>
      ) : null}

      {registryView !== 'rollout' && listQ.isPending ? <TableSkeleton rows={6} columns={6} /> : null}
      {registryView !== 'rollout' && listQ.isError ? (
        <State kind="error" title={t('fleet.loadError')} onAction={() => listQ.refetch()} actionLabel={t('fleet.retry')}>
          {formatApiError(listQ.error)}
        </State>
      ) : null}
      {registryView !== 'rollout' && !listQ.isPending && !listQ.isError && processed.length === 0 ? (
        <State
          kind="empty"
          title={registryView === 'archive' ? t('archive.emptyTitle') : t('fleet.emptyTitle')}
          actionLabel={registryView === 'live' && canEnrol ? t('fleet.add') : undefined}
          onAction={registryView === 'live' && canEnrol ? () => setAddOpen(true) : undefined}
        >
          {registryView === 'archive' ? t('archive.emptyBody') : t('fleet.emptyBody')}
        </State>
      ) : null}
      {registryView !== 'rollout' ? (
      <SectionBoundary label={t('fleet.tableLabel')}>
        {!listQ.isPending && !listQ.isError && processed.length > 0 ? (
          <Table>
            <TableFrame label={t('fleet.tableLabel')}>
              <TableHead>
                <tr>
                  {registryView === 'archive' ? (
                    <TableCell header className="w-10">
                      <span className="sr-only">{t('archive.selectRow')}</span>
                    </TableCell>
                  ) : null}
                  <TableCell header>{t('cols.computer')}</TableCell>
                  <TableCell header>{t('cols.signedIn')}</TableCell>
                  <TableCell header>{t('cols.webPath')}</TableCell>
                  <TableCell header>{t('cols.certificate')}</TableCell>
                  <TableCell header>{t('cols.lastSeen')}</TableCell>
                  <TableCell header>{t('cols.agent')}</TableCell>
                  <TableCell header className="w-10">
                    <span className="sr-only">{t('cols.open')}</span>
                  </TableCell>
                </tr>
              </TableHead>
              <tbody>
                {pageItems.map((row) => {
                  const pStatus = registryView === 'live' ? pathStatus(row) : null
                  const hostKey = normalizeHostKey(row.hostname)
                  const isDup = hostKey && dupKeys.has(hostKey)
                  return (
                    <TableRow key={row.device_id} selected={row.device_id === deviceId}>
                      {registryView === 'archive' ? (
                        <TableCell>
                          <input
                            type="checkbox"
                            aria-label={t('archive.selectRow')}
                            checked={selectedIds.has(row.device_id)}
                            onChange={(ev) => {
                              setSelectedIds((prev) => {
                                const next = new Set(prev)
                                if (ev.target.checked) next.add(row.device_id)
                                else next.delete(row.device_id)
                                return next
                              })
                            }}
                          />
                        </TableCell>
                      ) : null}
                      <TableCell>
                        <Link
                          to={`/computers/${encodeURIComponent(row.device_id)}`}
                          className="inline-flex items-center gap-2 font-medium text-ink hover:text-petrol"
                        >
                          <LaptopIcon className="size-4 text-ink-slate" aria-hidden />
                          <MonoText>{row.hostname || row.device_id}</MonoText>
                        </Link>
                        {isDup ? <span className="ms-2 text-xs text-safe">{t('fleet.duplicateHost')}</span> : null}
                      </TableCell>
                      <TableCell>{row.user || '—'}</TableCell>
                      <TableCell>
                        {registryView === 'live' && pStatus ? <Chip tone={pathChipTone(pStatus)}>{t(`path.${pStatus}`)}</Chip> : archivePathLabel(row, t)}
                      </TableCell>
                      <TableCell>
                        <Chip tone={certChipTone(row)}>
                          {isCaReenrolNeeded(row) ? t('detail.certReenrolLabel') : isOldCertificate(row) ? t('cert.old') : t('cert.current')}
                        </Chip>
                      </TableCell>
                      <TableCell>{formatRelativeHeartbeat(row.last_heartbeat, i18n.language) || '—'}</TableCell>
                      <TableCell>
                        <MonoText>{row.agent_version || row.telemetry?.agent_version || '—'}</MonoText>
                      </TableCell>
                      <TableCell>
                        <Link
                          to={`/computers/${encodeURIComponent(row.device_id)}`}
                          className="inline-flex rounded-md p-1 text-ink-slate hover:bg-panel-sunk"
                          aria-label={t('cols.open')}
                        >
                          <ChevronRightIcon className="size-4" aria-hidden />
                        </Link>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </tbody>
            </TableFrame>
            <TablePager
              from={(page - 1) * PAGE_SIZE + 1}
              to={(page - 1) * PAGE_SIZE + pageItems.length}
              total={processed.length}
              note={registryView === 'live' ? t('fleet.problemsFirst') : undefined}
              onPrevious={page > 1 ? () => setPage((p) => p - 1) : undefined}
              onNext={page < totalPages ? () => setPage((p) => p + 1) : undefined}
            />
          </Table>
        ) : null}
      </SectionBoundary>
      ) : null}

      {registryView === 'archive' && selectedIds.size > 0 ? (
        <div className="flex justify-end">
          <Button type="button" variant="secondary" onClick={() => setPendingClear(true)}>
            {t('archive.clearSelected', { count: selectedIds.size })}
          </Button>
        </div>
      ) : null}

      <SectionBoundary label={t('cols.open')}>
        <ComputerDetailDrawer row={activeRow} open={Boolean(deviceId && activeRow)} onClose={closeDrawer} locale={i18n.language} />
      </SectionBoundary>

      {canEnrol ? (
        <SectionBoundary label={t('fleet.add')}>
          <AddComputersDialog open={addOpen} onClose={() => setAddOpen(false)} />
        </SectionBoundary>
      ) : null}

      <Dialog
        open={Boolean(pendingDeleteRow)}
        title={t('archive.deleteTitle')}
        description={t('archive.deleteBody')}
        confirmText={String(pendingDeleteRow?.hostname || pendingDeleteRow?.device_id || '')}
        onClose={() => setPendingDeleteRow(null)}
        onConfirm={() => {
          if (pendingDeleteRow?.device_id) deleteMut.mutate(pendingDeleteRow.device_id)
          setPendingDeleteRow(null)
        }}
        danger
        confirmLabel={t('archive.deleteConfirm')}
      />
      <Dialog
        open={pendingClear}
        title={t('archive.clearTitle')}
        description={t('archive.clearBody', { count: selectedIds.size })}
        confirmText={String(selectedIds.size)}
        onClose={() => setPendingClear(false)}
        onConfirm={() => {
          clearMut.mutate([...selectedIds])
          setPendingClear(false)
        }}
        danger
        confirmLabel={t('archive.clearConfirm')}
      />
    </div>
  )
}

function archivePathLabel(row, t) {
  const status = String(row.status || '').toLowerCase()
  if (status === 'replaced') return t('archive.reasonReplaced')
  if (status === 'revoked') return t('archive.reasonRevoked')
  return t('archive.reasonUnknown', { status: row.status || '—' })
}

function HealthStat({ title, primary, hint, selected, onClick, tone, disabled }) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`flex flex-col gap-1 rounded-lg border bg-panel p-3 text-start hover:bg-panel-sunk disabled:cursor-default ${
        selected ? 'border-petrol' : 'border-seam'
      }`}
    >
      <span className="text-xs font-medium text-ink-slate">{title}</span>
      <Chip tone={tone} className="w-fit">
        {primary}
      </Chip>
      {hint ? <span className="text-xs text-ink-slate">{hint}</span> : null}
    </button>
  )
}
