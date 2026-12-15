import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { MoreHorizontalIcon } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Drawer } from '@/components/ksar/Drawer.jsx'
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
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { AddRuleDrawer } from './AddRuleDrawer.jsx'
import { BlocklistFeedPanel } from './BlocklistFeedPanel.jsx'
import { ImportListPanel } from './ImportListPanel.jsx'
import { useRowMenu } from './useRowMenu.js'
import {
  useBlocklistMutations,
  useBlocklistQuery,
  useOverrideMutations,
  useOverridesQuery,
  useWhitelistMutations,
  useWhitelistQuery,
} from '@/features/protect/api/usePolicyQueries.js'
import { stripRuleInput } from '@/features/protect/lib/domainInput.js'
import { RULE_FILTER_IDS, ruleMatchesFilter, ruleMatchesSearch } from '@/features/protect/lib/ruleFilters.js'
import { overrideRowsFromApi } from '@/features/protect/lib/overrideRows.js'
import {
  CLIENT_MERGE_CAP,
  paginateRuleRows,
  rulesMergeCapExceeded,
  rulesServerListKind,
  rulesUseClientMerge,
  serverPagerMeta,
} from '@/features/protect/lib/rulePagination.js'
import { SectionBoundary } from '@/features/overview/components/SectionBoundary.jsx'
import { removeSniBypass, getSniBypassList } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const TENANT = 'global'

/**
 * Remember which do-not-inspect saves the edge did not apply (W1-A `not_applied` on the
 * sni-bypass add/remove answer). The list API does not report it, so this covers this
 * session's saves. The listeners render writes the whole set, so one applied save applies
 * every earlier one: an answer without `not_applied` clears the map.
 * @param {Map<string, { action: 'add' | 'remove', message: string }>} prev
 * @param {string} domain
 * @param {'add' | 'remove'} action
 * @param {unknown} notApplied
 */
function nextNotApplied(prev, domain, action, notApplied) {
  const message = typeof notApplied === 'string' ? notApplied.trim() : ''
  if (!message) return prev.size ? new Map() : prev
  const next = new Map(prev)
  next.set(domain, { action, message })
  return next
}

function kindChip(kind, verdict, t) {
  if (kind === 'allow') return <Chip tone="allow">{t('rules.chipAllow')}</Chip>
  if (kind === 'block') return <Chip tone="block">{t('rules.chipBlock')}</Chip>
  if (kind === 'sni') return <Chip tone="neutral">{t('rules.chipSni')}</Chip>
  if (verdict === 'block') return <Chip tone="block">{t('rules.chipForcedBlock')}</Chip>
  return <Chip tone="allow">{t('rules.chipForcedAllow')}</Chip>
}

function RowMenu({ domain, canPolicyEdit, canTest, open, onToggle, onTest, onDelete, t }) {
  const triggerRef = useRef(null)
  const closeMenu = () => {
    if (open) onToggle()
  }
  const menuRef = useRowMenu(open, closeMenu, triggerRef)
  if (!canTest && !canPolicyEdit) return null
  return (
    <div className="relative">
      <button
        ref={triggerRef}
        type="button"
        className="inline-flex min-h-9 items-center justify-center rounded-md px-2 text-ink-slate hover:bg-petrol-wash hover:text-ink"
        aria-expanded={open}
        aria-haspopup="menu"
        aria-label={t('rules.rowMenu', { domain })}
        onClick={onToggle}
      >
        <MoreHorizontalIcon className="size-4" />
      </button>
      {open ? (
        <div
          ref={menuRef}
          role="menu"
          className="absolute end-0 z-10 mt-1 min-w-[10rem] rounded-lg border border-seam bg-panel p-1 shadow-sm"
        >
          {canTest ? (
            <button
              type="button"
              role="menuitem"
              className="block w-full rounded-md px-3 py-2 text-start text-sm hover:bg-panel-sunk"
              onClick={onTest}
            >
              {t('rules.menuTest')}
            </button>
          ) : null}
          {canPolicyEdit ? (
            <button
              type="button"
              role="menuitem"
              className="block w-full rounded-md px-3 py-2 text-start text-sm text-block hover:bg-block-wash"
              onClick={onDelete}
            >
              {t('rules.menuDelete')}
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

export default function RulesPage() {
  const { t, i18n } = useTranslation('protect')
  // W3-C1: Test a site uses POST /admin/classify/test (policy editor and above).
  const { canPolicyEdit, isAdmin, isSuperadmin } = useAuth()
  const canTest = Boolean(canPolicyEdit)
  const navigate = useNavigate()
  const location = useLocation()
  const toast = useToast()
  const qc = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const q = searchParams.get('q') || ''
  const [searchDraft, setSearchDraft] = useState(q)
  const [filters, setFilters] = useState(() => new Set(RULE_FILTER_IDS))
  const [page, setPage] = useState(1)
  const pageSize = 50
  const [addOpen, setAddOpen] = useState(false)
  const [addInitialDomain, setAddInitialDomain] = useState('')
  const [importOpen, setImportOpen] = useState(searchParams.get('import') === '1')
  const [menuDomain, setMenuDomain] = useState(null)
  const [deleteRow, setDeleteRow] = useState(null)
  const [feedOpen, setFeedOpen] = useState(false)
  const [notApplied, setNotApplied] = useState(() => new Map())
  const addDomainConsumed = useRef(false)

  const serverListKind = rulesServerListKind(filters)
  const clientMerge = rulesUseClientMerge(filters)

  useEffect(() => {
    setSearchDraft((prev) => (prev === q ? prev : q))
  }, [q])

  useEffect(() => {
    const f = searchParams.get('filter')
    if (f === 'sni' && isAdmin) setFilters(new Set(['sni']))
    else if (f === 'block') setFilters(new Set(['block']))
    else if (f === 'allow') setFilters(new Set(['allow']))
    if (searchParams.get('import') === '1') setImportOpen(true)
    const next = new URLSearchParams(searchParams)
    next.delete('filter')
    if (next.toString() !== searchParams.toString()) setSearchParams(next, { replace: true })
  }, [searchParams, isAdmin, setSearchParams])

  useEffect(() => {
    const fromState = !addDomainConsumed.current ? location.state?.addDomain : ''
    const addRaw = searchParams.get('add') || fromState || ''
    const host = stripRuleInput(String(addRaw))
    if (!host) return
    setAddInitialDomain(host)
    setAddOpen(true)
    const next = new URLSearchParams(searchParams)
    next.delete('add')
    if (next.toString() !== searchParams.toString()) setSearchParams(next, { replace: true })
    if (fromState) {
      addDomainConsumed.current = true
      navigate('.', { replace: true, state: null })
    }
  }, [location.state, navigate, searchParams, setSearchParams])

  useEffect(() => {
    const nextQ = searchDraft.trim()
    if (nextQ === q.trim()) return undefined
    const handle = window.setTimeout(() => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev)
          if (nextQ) next.set('q', nextQ)
          else next.delete('q')
          return next
        },
        { replace: true },
      )
      setPage(1)
    }, 300)
    return () => window.clearTimeout(handle)
  }, [searchDraft, q, setSearchParams])

  const allowOn = filters.has('allow')
  const blockOn = filters.has('block')
  const forcedOn = filters.has('forced')
  const sniOn = filters.has('sni') && isAdmin

  // F-014: one filter pages on the server; several filters merge pages of 1,000 up to the cap.
  const listParams = clientMerge ? { merge: true, q } : { page, pageSize, q }
  const whitelistQ = useWhitelistQuery(TENANT, listParams, { enabled: allowOn })
  const blocklistQ = useBlocklistQuery(TENANT, listParams, { enabled: blockOn })
  const overridesQ = useOverridesQuery(TENANT)
  const sniQ = useQuery({
    queryKey: ['admin', 'sni-bypass'],
    queryFn: getSniBypassList,
    enabled: sniOn,
  })

  // F-189: when the list API returns not_applied per rule (edge state), seed the chip map so it
  // survives a reload. Until W3-N updates admin_network.py, domains are plain strings.
  useEffect(() => {
    if (!sniQ.data) return
    const sniDomains = Array.isArray(sniQ.data?.domains)
      ? sniQ.data.domains
      : Array.isArray(sniQ.data)
        ? sniQ.data
        : []
    const fromList = new Map()
    for (const entry of sniDomains) {
      if (entry && typeof entry === 'object' && entry.domain && typeof entry.not_applied === 'string' && entry.not_applied.trim()) {
        fromList.set(entry.domain, { action: 'add', message: entry.not_applied.trim() })
      }
    }
    const mapField = sniQ.data?.not_applied
    if (mapField && typeof mapField === 'object' && !Array.isArray(mapField)) {
      for (const [domain, message] of Object.entries(mapField)) {
        if (typeof message === 'string' && message.trim()) {
          fromList.set(domain, { action: 'add', message: message.trim() })
        }
      }
    }
    if (fromList.size) setNotApplied(fromList)
  }, [sniQ.data])

  const whitelistMut = useWhitelistMutations(TENANT)
  const blocklistMut = useBlocklistMutations(TENANT)
  const overrideMut = useOverrideMutations(TENANT)

  const removeSniMut = useMutation({
    mutationFn: (domain) => removeSniBypass(domain),
    onSuccess: (data, domain) => {
      qc.invalidateQueries({ queryKey: ['admin', 'sni-bypass'] })
      setNotApplied((prev) => nextNotApplied(prev, domain, 'remove', data?.not_applied))
      toast(data?.not_applied ? t('rules.notAppliedToast') : t('rules.deletedToast'))
      setDeleteRow(null)
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const onRuleSaved = useCallback(
    (domain, result) => {
      if (result?.kind === 'sni') {
        setNotApplied((prev) => nextNotApplied(prev, domain, 'add', result.notApplied))
      }
      toast(result?.notApplied ? t('rules.notAppliedToast') : t('rules.savedToast'))
    },
    [t, toast],
  )

  const rows = useMemo(() => {
    /** @type {{ kind: string, domain: string, verdict?: string }[]} */
    const merged = []
    if (allowOn) {
      for (const domain of whitelistQ.data?.domains ?? []) merged.push({ kind: 'allow', domain })
    }
    if (blockOn) {
      for (const domain of blocklistQ.data?.domains ?? []) merged.push({ kind: 'block', domain })
    }
    if (forcedOn) {
      for (const row of overrideRowsFromApi(overridesQ.data)) {
        merged.push({ kind: 'override', domain: row.domain, verdict: row.verdict })
      }
    }
    if (sniOn) {
      const sniDomains = Array.isArray(sniQ.data?.domains)
        ? sniQ.data.domains
        : Array.isArray(sniQ.data)
          ? sniQ.data
          : []
      for (const domain of sniDomains) {
        const d = typeof domain === 'string' ? domain : domain?.domain
        if (d) merged.push({ kind: 'sni', domain: d })
      }
    }
    return merged
      .filter((row) => ruleMatchesFilter(row, filters))
      .filter((row) => ruleMatchesSearch(q, row))
      .sort((a, b) => a.domain.localeCompare(b.domain))
  }, [allowOn, blockOn, forcedOn, sniOn, whitelistQ.data, blocklistQ.data, overridesQ.data, sniQ.data, filters, q])

  // Only the merged view is capped; a single filter pages through the whole list on the server.
  const capExceeded = useMemo(
    () =>
      clientMerge
        ? rulesMergeCapExceeded({
            allowOn,
            blockOn,
            allowTotal: whitelistQ.data?.total ?? 0,
            blockTotal: blocklistQ.data?.total ?? 0,
            cap: CLIENT_MERGE_CAP,
          })
        : [],
    [clientMerge, allowOn, blockOn, whitelistQ.data?.total, blocklistQ.data?.total],
  )
  const notAppliedRows = [...notApplied.entries()]
  const lastNotApplied = notAppliedRows.length ? notAppliedRows[notAppliedRows.length - 1][1].message : ''

  const paged = useMemo(() => {
    if (serverListKind === 'allow') {
      const total = whitelistQ.data?.total ?? rows.length
      return {
        ...serverPagerMeta({ page, pageSize, total, rowCount: rows.length }),
        pageRows: rows,
      }
    }
    if (serverListKind === 'block') {
      const total = blocklistQ.data?.total ?? rows.length
      return {
        ...serverPagerMeta({ page, pageSize, total, rowCount: rows.length }),
        pageRows: rows,
      }
    }
    return paginateRuleRows(rows, page, pageSize)
  }, [serverListKind, whitelistQ.data?.total, blocklistQ.data?.total, rows, page, pageSize])

  useEffect(() => {
    if (page > paged.totalPages) setPage(paged.totalPages)
  }, [page, paged.totalPages])

  const loading =
    (allowOn && whitelistQ.isPending) ||
    (blockOn && blocklistQ.isPending) ||
    (forcedOn && overridesQ.isPending) ||
    (sniOn && sniQ.isPending)

  const listError = whitelistQ.error || blocklistQ.error || overridesQ.error || sniQ.error

  const toggleFilter = useCallback((id) => {
    setFilters((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      if (!next.size) return new Set(RULE_FILTER_IDS)
      return next
    })
    setPage(1)
  }, [])

  async function confirmDelete() {
    if (!deleteRow || !canPolicyEdit) return
    const { domain, kind } = deleteRow
    try {
      if (kind === 'allow') await whitelistMut.remove.mutateAsync(domain)
      else if (kind === 'block') await blocklistMut.remove.mutateAsync(domain)
      else if (kind === 'override') await overrideMut.remove.mutateAsync(domain)
      else if (kind === 'sni') {
        await removeSniMut.mutateAsync(domain)
        return
      }
      toast(t('rules.deletedToast'))
      setDeleteRow(null)
    } catch (err) {
      toast(formatApiError(err))
    }
  }

  const deletePending =
    whitelistMut.remove.isPending ||
    blocklistMut.remove.isPending ||
    overrideMut.remove.isPending ||
    removeSniMut.isPending

  const showTable = !loading && !listError && paged.pageRows.length > 0
  const showEmpty = !loading && !listError && paged.pageRows.length === 0

  return (
    <div className="flex flex-col gap-5">
      <PageHead
        title={t('rules.title')}
        subtitle={t('rules.subtitle')}
        actions={
          canPolicyEdit ? (
            <div className="flex flex-wrap gap-2">
              <Button variant="ghost" onClick={() => setFeedOpen((v) => !v)}>
                {t('blocklistFeed.title')}
              </Button>
              <Button variant="secondary" onClick={() => setImportOpen(true)}>
                {t('rules.importList')}
              </Button>
              <Button variant="primary" onClick={() => setAddOpen(true)}>
                {t('rules.addRule')}
              </Button>
            </div>
          ) : null
        }
      />
      <Notice tone="info" title={t('rules.appliesToEveryone')}>
        {t('rules.noteNotScope')}
      </Notice>

      {feedOpen ? (
        <SectionBoundary label={t('blocklistFeed.title')}>
          <BlocklistFeedPanel />
        </SectionBoundary>
      ) : null}

      {!canPolicyEdit ? <Notice tone="viewOnly" title={t('rules.readOnly')} /> : null}

      <TableToolbar>
        <FilterField
          id="rules-search"
          label={t('rules.searchLabel')}
          value={searchDraft}
          onChange={(e) => setSearchDraft(e.target.value)}
          placeholder={t('rules.searchPlaceholder')}
        />
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('rules.filterGroup')}>
          <FilterChip selected={filters.has('allow')} onClick={() => toggleFilter('allow')}>
            {t('rules.filterAllow')}
            {allowOn ? ` · ${whitelistQ.data?.total ?? '…'}` : ''}
          </FilterChip>
          <FilterChip selected={filters.has('block')} onClick={() => toggleFilter('block')}>
            {t('rules.filterBlock')}
            {blockOn ? ` · ${blocklistQ.data?.total ?? '…'}` : ''}
          </FilterChip>
          <FilterChip selected={filters.has('forced')} onClick={() => toggleFilter('forced')}>
            {t('rules.filterForced')}
          </FilterChip>
          {isAdmin ? (
            <FilterChip selected={filters.has('sni')} onClick={() => toggleFilter('sni')}>
              {t('rules.filterSni')}
            </FilterChip>
          ) : null}
        </div>
      </TableToolbar>

      <Notice tone="info" title={t('rules.addedByGap')}>
        {t('rules.addedByGapDetail')}
      </Notice>

      {capExceeded.length ? (
        <Notice tone="warning" title={t('rules.mergeCapTitle')}>
          {t('rules.mergeCapBody', { cap: CLIENT_MERGE_CAP.toLocaleString(i18n.language) })}
        </Notice>
      ) : null}

      {notAppliedRows.length ? (
        <Notice
          tone="warning"
          title={t('rules.notAppliedTitle')}
          action={
            <Link to="/health" className="text-sm font-medium underline">
              {t('rules.notAppliedAction')}
            </Link>
          }
        >
          <p>{t('rules.notAppliedBody', { domains: notAppliedRows.map(([domain]) => domain).join(', ') })}</p>
          <p className="mt-1 text-xs text-ink-slate">{lastNotApplied}</p>
        </Notice>
      ) : null}

      <SectionBoundary label={t('rules.tableLabel')}>
        {listError ? (
          <State kind="error" title={t('rules.loadError')} onAction={() => void qc.invalidateQueries()} actionLabel={t('rules.retry')}>
            {formatApiError(listError)}
          </State>
        ) : null}

        {!listError && loading ? <TableSkeleton rows={6} columns={4} label={t('rules.loading')} /> : null}

        {showEmpty ? (
          <State
            kind="empty"
            title={t('rules.emptyTitle')}
            onAction={canPolicyEdit ? () => setAddOpen(true) : undefined}
            actionLabel={canPolicyEdit ? t('rules.addRule') : undefined}
          >
            {t('rules.emptyBody')}
          </State>
        ) : null}

        {showTable ? (
          <Table>
            <TableFrame label={t('rules.tableLabel')}>
              <TableHead>
                <tr>
                  <TableCell header>{t('rules.colDomain')}</TableCell>
                  <TableCell header>{t('rules.colType')}</TableCell>
                  <TableCell header>{t('rules.colAdded')}</TableCell>
                  <TableCell header className="w-16">
                    <span className="sr-only">{t('rules.colActions')}</span>
                  </TableCell>
                </tr>
              </TableHead>
              <tbody>
                {paged.pageRows.map((row) => (
                  <TableRow key={`${row.kind}-${row.domain}`}>
                    <TableCell host>
                      <MonoText>{row.domain}</MonoText>
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex flex-wrap items-center gap-1.5">
                        {kindChip(row.kind, row.verdict, t)}
                        {row.kind === 'sni' && notApplied.get(row.domain)?.action === 'add' ? (
                          <span title={notApplied.get(row.domain)?.message}>
                            <Chip tone="safe">{t('rules.notAppliedChip')}</Chip>
                          </span>
                        ) : null}
                      </span>
                    </TableCell>
                    <TableCell className="text-ink-slate">{t('rules.addedUnavailable')}</TableCell>
                    <TableCell>
                      <RowMenu
                        domain={row.domain}
                        canPolicyEdit={canPolicyEdit}
                        canTest={canTest}
                        open={menuDomain === row.domain}
                        onToggle={() => setMenuDomain(menuDomain === row.domain ? null : row.domain)}
                        onTest={() => {
                          setMenuDomain(null)
                          navigate(`/test-site?url=${encodeURIComponent(row.domain)}`)
                        }}
                        onDelete={() => {
                          setMenuDomain(null)
                          setDeleteRow(row)
                        }}
                        t={t}
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
            <TablePager
              from={paged.from}
              to={paged.to}
              total={paged.total}
              onPrevious={paged.safePage > 1 ? () => setPage((p) => p - 1) : undefined}
              onNext={
                paged.safePage < paged.totalPages && !capExceeded.length
                  ? () => setPage((p) => p + 1)
                  : undefined
              }
            />
          </Table>
        ) : null}
      </SectionBoundary>

      <SectionBoundary label={t('rules.addTitle')}>
        <AddRuleDrawer
          open={addOpen}
          onClose={() => {
            setAddOpen(false)
            setAddInitialDomain('')
          }}
          initialDomain={addInitialDomain}
          canEdit={canPolicyEdit}
          isAdmin={isAdmin}
          canPreview={canTest}
          onSaved={onRuleSaved}
        />
      </SectionBoundary>

      <SectionBoundary label={t('import.title')}>
        <Drawer open={importOpen} onClose={() => setImportOpen(false)} title={t('import.title')}>
          <ImportListPanel canEdit={canPolicyEdit} onClose={() => setImportOpen(false)} />
        </Drawer>
      </SectionBoundary>

      <Dialog
        open={Boolean(deleteRow)}
        title={t('rules.deleteTitle')}
        description={t('rules.deleteBody', { domain: deleteRow?.domain })}
        confirmText={deleteRow?.domain}
        danger
        onClose={() => !deletePending && setDeleteRow(null)}
        onConfirm={() => void confirmDelete()}
        confirmDisabled={deletePending}
        confirmLabel={deletePending ? t('rules.deleting') : t('rules.deleteConfirm')}
      />

      {canTest ? (
        <p className="text-xs text-ink-slate">
          <Link to="/test-site" className="underline">
            {t('rules.testSiteLink')}
          </Link>
        </p>
      ) : null}
    </div>
  )
}
