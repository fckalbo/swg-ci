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
import { Segmented } from '@/components/ksar/Segmented.jsx'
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
import { assertArchiveOnlyIds } from './lib/endpointRegistry.js'
import { isCaReenrolNeeded, isNoGateway, isOldCertificate, pathStatus, refusedOrders } from './lib/fleetHealth.js'
import { formatRelativeHeartbeat } from './lib/formatRelative.js'
import { parseUtilization } from './lib/utilization.js'

const PAGE_SIZE = 10
// W7-LINUX: GET /admin/endpoints?os= (sidecar fleet_health.OS_FILTERS); '' is every PC.
const OS_FILTERS = ['', 'windows', 'linux', 'macos', 'unknown']
// Round 6 (honesty): All and Windows always show. Linux, macOS and "Other or unknown" show only when
// at least one PC of the view reports that OS (the server's whole-view os_counts); no counts, no guess.
const OS_FILTERS_ALWAYS = new Set(['', 'windows'])

function osFiltersShown(osCounts) {
  return OS_FILTERS.filter((value) => OS_FILTERS_ALWAYS.has(value) || Number(osCounts?.[value] ?? 0) > 0)
}
const SEARCH_DEBOUNCE_MS = 250

/**
 * GET /admin/endpoints with the server paging contract (C-06 / AG-06): one page at a time; search,
 * health filter and order run on the server over every PC; `total`, `status_total` and `health`
 * are counted there.
 * @param {Record<string, string | number>} params
 */
async function fetchEndpoints(params) {
  const { data } = await api.get('/admin/endpoints', { params })
  return data
}

function pathChipTone(status) {
  if (status === 'offPath') return 'block'
  if (status === 'onPath') return 'allow'
  return 'safe'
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
  const [osFilter, setOsFilter] = useState('')
  const [filter, setFilter] = useState(() => searchParams.get('q') || '')
  const [search, setSearch] = useState(() => (searchParams.get('q') || '').trim())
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

  useEffect(() => {
    const id = setTimeout(() => setSearch(filter.trim()), SEARCH_DEBOUNCE_MS)
    return () => clearTimeout(id)
  }, [filter])

  // Tab counts and health tiles: whole-fleet numbers from the server (one row is enough).
  const liveQ = useQuery({
    queryKey: ['admin-endpoints', 'summary', 'live'],
    queryFn: () => fetchEndpoints({ status: 'live', skip: 0, limit: 1 }),
  })

  const listView = registryView === 'archive' ? 'archive' : 'live'
  const listQ = useQuery({
    queryKey: ['admin-endpoints', 'page', listView, page, search, listView === 'live' ? healthFilter : null, osFilter],
    queryFn: () => {
      /** @type {Record<string, string | number>} */
      const params = {
        status: listView,
        skip: (page - 1) * PAGE_SIZE,
        limit: PAGE_SIZE,
        order: listView === 'live' ? 'problems' : 'heartbeat',
      }
      if (search) params.q = search
      if (listView === 'live' && healthFilter) params.health = healthFilter
      if (osFilter) params.os = osFilter
      return fetchEndpoints(params)
    },
    enabled: registryView !== 'rollout',
    // Keep the last page on screen while the next one loads, within the same view only.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey?.[2] === listView ? prev : undefined),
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
    queryKey: ['admin-endpoints', 'summary', 'archive'],
    queryFn: () => fetchEndpoints({ status: 'archive', skip: 0, limit: 1 }),
  })

  const pageItems = useMemo(() => listQ.data?.items ?? [], [listQ.data])
  const listTotal = Number(listQ.data?.total ?? 0)
  const osCounts = (listView === 'archive' ? archiveQ : liveQ).data?.os_counts
  const osOptions = osFiltersShown(osCounts).map((value) => ({ value, label: osFilterLabel(value, t) }))
  const util = useMemo(() => parseUtilization(liveQ.data), [liveQ.data])
  const health = useMemo(() => serverHealth(liveQ.data?.health), [liveQ.data])
  // No server answer yet (or an error): show a dash, never a made-up 0.
  const healthKnown = Boolean(liveQ.data?.health)
  const tileNum = (v) => (healthKnown ? String(v) : '—')

  const totalPages = Math.max(1, Math.ceil(listTotal / PAGE_SIZE))

  useEffect(() => setPage(1), [registryView, healthFilter, osFilter, search])
  useEffect(() => setSelectedIds(new Set()), [registryView, page, healthFilter, osFilter, search])
  useEffect(() => {
    if (listQ.data && page > totalPages) setPage(totalPages)
  }, [listQ.data, page, totalPages])

  // A deep link to a PC on another page: look that one PC up on the server.
  const pageRow = useMemo(
    () => (deviceId ? pageItems.find((row) => row.device_id === deviceId) || null : null),
    [pageItems, deviceId],
  )
  const deepQ = useQuery({
    queryKey: ['admin-endpoints', 'one', deviceId],
    queryFn: () => fetchEndpoints({ status: 'all', q: deviceId, skip: 0, limit: 5 }),
    enabled: Boolean(deviceId) && !pageRow && listQ.isFetched,
  })
  const activeRow = useMemo(() => {
    if (!deviceId) return null
    return pageRow || (deepQ.data?.items ?? []).find((row) => row.device_id === deviceId) || null
  }, [deviceId, pageRow, deepQ.data])

  const closeDrawer = () => navigate(registryView === 'archive' ? '/computers?tab=archive' : '/computers')

  const tabs = [
    { id: 'live', label: t('tabs.inUse', { count: Number(liveQ.data?.status_total ?? 0) }) },
    { id: 'archive', label: t('tabs.archive', { count: Number(archiveQ.data?.status_total ?? 0) }) },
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
          className={`grid gap-2 sm:grid-cols-2 ${['lg:grid-cols-5', 'lg:grid-cols-6', 'lg:grid-cols-7'][(health.controlUnreachable ? 1 : 0) + (health.agentRefusing ? 1 : 0)]}`}
        >
          <HealthStat
            title={t('health.onPath')}
            primary={healthKnown ? t('health.onPathCount', { on: health.onPath, total: health.total }) : '—'}
            selected={healthFilter === 'onPath'}
            onClick={() => setHealthFilter(healthFilter === 'onPath' ? null : 'onPath')}
            tone="allow"
          />
          <HealthStat
            title={t('health.silent')}
            primary={tileNum(health.silent)}
            hint={health.samples.silent.slice(0, 2).join(', ')}
            selected={healthFilter === 'silent'}
            onClick={() => setHealthFilter(healthFilter === 'silent' ? null : 'silent')}
            tone="safe"
          />
          <HealthStat
            title={t('health.offPath')}
            primary={tileNum(health.offPath)}
            hint={health.samples.offPath[0] ? t('health.offPathHint', { host: health.samples.offPath[0] }) : ''}
            selected={healthFilter === 'offPath'}
            onClick={() => setHealthFilter(healthFilter === 'offPath' ? null : 'offPath')}
            tone="block"
          />
          {health.agentRefusing ? (
            <HealthStat
              title={t('health.agentRefusing')}
              primary={String(health.agentRefusing)}
              hint={t('health.agentRefusingHint', { host: health.samples.agentRefusing[0] || '' })}
              selected={healthFilter === 'agentRefusing'}
              onClick={() => setHealthFilter(healthFilter === 'agentRefusing' ? null : 'agentRefusing')}
              tone="safe"
            />
          ) : null}
          {health.controlUnreachable ? (
            <HealthStat
              title={t('health.controlUnreachable')}
              primary={String(health.controlUnreachable)}
              hint={t('health.controlUnreachableHint', { host: health.samples.controlUnreachable[0] || '' })}
              selected={healthFilter === 'controlUnreachable'}
              onClick={() => setHealthFilter(healthFilter === 'controlUnreachable' ? null : 'controlUnreachable')}
              tone="safe"
            />
          ) : null}
          <HealthStat
            title={t('health.oldCert')}
            primary={tileNum(health.oldCert)}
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
        <Segmented
          label={t('cols.os')}
          options={osOptions}
          value={osFilter}
          onChange={setOsFilter}
        />
        <FilterField
          label={t('fleet.search')}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={t('fleet.searchPlaceholder')}
        />
      </TableToolbar>
      ) : null}

      {registryView !== 'rollout' && listQ.isPending ? <TableSkeleton rows={6} columns={7} /> : null}
      {registryView !== 'rollout' && listQ.isError ? (
        <State kind="error" title={t('fleet.loadError')} onAction={() => listQ.refetch()} actionLabel={t('fleet.retry')}>
          {formatApiError(listQ.error)}
        </State>
      ) : null}
      {registryView !== 'rollout' && listQ.data && listQ.data.complete === false ? (
        <Notice tone="warning" title={t('fleet.incompleteTitle')}>
          {t('fleet.incompleteBody', { count: Number(listQ.data.status_total ?? 0) })}
        </Notice>
      ) : null}
      {registryView !== 'rollout' && !listQ.isPending && !listQ.isError && listTotal === 0 && osFilter ? (
        <State kind="empty" title={t('fleet.noMatchTitle')}>
          {t('fleet.noMatchBody')}
        </State>
      ) : null}
      {registryView !== 'rollout' && !listQ.isPending && !listQ.isError && listTotal === 0 && !osFilter ? (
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
        {!listQ.isPending && !listQ.isError && pageItems.length > 0 ? (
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
                  <TableCell header>{t('cols.os')}</TableCell>
                  <TableCell header>{t('cols.reportedUser')}</TableCell>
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
                  const pStatus = registryView === 'live' ? row.path_status || pathStatus(row) : null
                  const isDup = registryView === 'live' && row.duplicate_hostname === true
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
                      <TableCell>
                        <span title={reportedOs(row) || undefined}>{osLabel(reportedOs(row), t)}</span>
                      </TableCell>
                      <TableCell>{row.user || '—'}</TableCell>
                      <TableCell>
                        {registryView === 'live' && pStatus ? <Chip tone={pathChipTone(pStatus)}>{t(`path.${pStatus}`)}</Chip> : archivePathLabel(row, t)}
                        {registryView === 'live' && pStatus === 'offPath' && isNoGateway(row) ? (
                          <div className="mt-1 text-xs text-ink-slate">{t('path.noGatewayHint')}</div>
                        ) : null}
                        {registryView === 'live' && (pStatus === 'needsAgentUpdate' || pStatus === 'refusingOrders') && refusedOrders(row).length ? (
                          <div className="mt-1 text-xs text-ink-slate">
                            <MonoText>{refusedOrders(row).slice(0, 2).join(', ')}</MonoText>
                          </div>
                        ) : null}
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
              total={listTotal}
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

/** The OS the PC reported (enrolment, then heartbeat telemetry), as the sidecar reads it. */
function reportedOs(row) {
  return String(row.os || row.telemetry?.os || '').trim()
}

/**
 * W7-LINUX row 24: Windows and Linux by the sidecar's alert rule (reachability.py), plus macOS; any other value as
 * reported, never a guess; nothing reported is "Unknown".
 */
function osLabel(os, t) {
  const v = os.toLowerCase()
  if (!v) return t('os.unknown')
  if (v.includes('windows')) return t('os.windows')
  if (v.includes('linux')) return t('os.linux')
  if (v.includes('darwin') || v.includes('macos')) return t('os.macos')
  return os
}

/** Filter choice label; "unknown" also holds any OS the console does not name (sidecar os_family). */
function osFilterLabel(value, t) {
  if (!value) return t('os.all')
  if (value === 'unknown') return t('os.unknownOrOther')
  return t(`os.${value}`)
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

/**
 * Tile numbers from the server (`health` of GET /admin/endpoints?status=live, sidecar pilot/fleet_health.py).
 * @param {Record<string, unknown> | null | undefined} h
 */
function serverHealth(h) {
  const n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0)
  const list = (v) => (Array.isArray(v) ? v.map(String).filter(Boolean) : [])
  const samples = /** @type {Record<string, unknown>} */ (h?.samples && typeof h.samples === 'object' ? h.samples : {})
  return {
    total: n(h?.total),
    onPath: n(h?.onPath),
    silent: n(h?.silent),
    offPath: n(h?.offPath),
    controlUnreachable: n(h?.controlUnreachable),
    oldCert: n(h?.oldCert),
    agentRefusing: n(h?.agentRefusing),
    samples: {
      silent: list(samples.silent),
      offPath: list(samples.offPath),
      controlUnreachable: list(samples.controlUnreachable),
      agentRefusing: list(samples.agentRefusing),
    },
  }
}
