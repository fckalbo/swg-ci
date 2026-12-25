import { ArrowRightIcon, CheckCheckIcon, RotateCwIcon, CircleCheckIcon, CircleDashedIcon, DatabaseIcon, SettingsIcon, XIcon } from 'lucide-react'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { formatTime } from '@/shared/ui/Bdi.jsx'
import AlertDetail from './AlertDetail.jsx'
import AlertGroupHeader from './AlertGroupHeader.jsx'
import AlertRow from './AlertRow.jsx'
import { groupItems, panelState, sourceFilters } from './bellModel.js'

const FOCUSABLE = 'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'

/**
 * While the modal sheet is open, everything else on the page is inert (spec §11.1: scrim = modal).
 * @param {boolean} open
 * @param {HTMLElement | null} keep
 */
function useInertSiblings(open, keep) {
  useEffect(() => {
    if (!open || !keep || typeof document === 'undefined') return undefined
    const changed = []
    for (const el of Array.from(document.body.children)) {
      if (el === keep || el.contains(keep) || el.hasAttribute('inert')) continue
      el.setAttribute('inert', '')
      changed.push(el)
    }
    return () => {
      for (const el of changed) el.removeAttribute('inert')
    }
  }, [open, keep])
}

const CHIP = cn('inline-flex h-7 items-center rounded-full border px-3 text-xs font-medium', FOCUS_RING)
const HEADER_BTN = cn('inline-flex size-8 items-center justify-center rounded-md text-ink-slate hover:bg-panel-sunk hover:text-ink', FOCUS_RING)

/**
 * Bell side sheet (spec §3.4, §6; designer's 448 px sheet with a scrim, so a modal dialog).
 * It anchors at the inline end, so it opens on the left in Arabic.
 *
 * @param {{
 *   id: string,
 *   open: boolean,
 *   onClose: () => void,
 *   summary: any,
 *   items: any[],
 *   isError: boolean,
 *   isLoading: boolean,
 *   canAct: boolean,
 *   actions: any,
 *   lastGoodAt?: string | number | null,
 *   onItemOpened?: (item: any) => void,
 *   links?: { alertsPage: boolean, howOften: boolean },
 * }} props
 */
export default function BellPanel({
  id,
  open,
  onClose,
  summary,
  items,
  isError,
  isLoading,
  canAct,
  actions,
  lastGoodAt = null,
  onItemOpened,
  onRetry,
  links = { alertsPage: true, howOften: true },
}) {
  const { t, i18n } = useTranslation()
  const titleId = useId()
  const [host, setHost] = useState(/** @type {HTMLDivElement | null} */ (null))
  const dialogRef = useRef(/** @type {HTMLDivElement | null} */ (null))
  const titleRef = useRef(/** @type {HTMLHeadingElement | null} */ (null))
  const [filter, setFilter] = useState('all')
  const [collapsed, setCollapsed] = useState(/** @type {Record<string, boolean>} */ ({ resolved: true }))
  const [openId, setOpenId] = useState(/** @type {string | null} */ (null))
  const [returnTo, setReturnTo] = useState(/** @type {string | null} */ (null))
  const [busyAll, setBusyAll] = useState(false)

  useInertSiblings(open, host)

  const state = panelState({ summary, isError, isLoading, items })
  const readOnly = state === 'store-down'
  const filters = sourceFilters(summary?.scope ?? 'all')
  const groups = useMemo(() => groupItems(items || [], filter), [items, filter])
  const flat = useMemo(() => groups.flatMap((g) => g.items), [groups])
  const openIndex = openId ? flat.findIndex((it) => String(it.id) === openId) : -1
  const openItem = openIndex >= 0 ? flat[openIndex] : null

  useEffect(() => {
    if (open && !openId) titleRef.current?.focus?.()
  }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  // Back from the detail: focus returns to the row that opened it.
  useEffect(() => {
    if (openId || !returnTo || !dialogRef.current) return
    const li = Array.from(dialogRef.current.querySelectorAll('li[data-alert-id]')).find(
      (el) => el.getAttribute('data-alert-id') === returnTo,
    )
    const row = li?.querySelector('[data-alert-open]')
    if (row instanceof HTMLElement) row.focus()
    setReturnTo(null)
  }, [openId, returnTo])

  if (!open || typeof document === 'undefined') return null

  /** @param {import('react').KeyboardEvent} e */
  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault()
      onClose()
      return
    }
    if (e.key !== 'Tab' || !dialogRef.current) return
    const nodes = Array.from(dialogRef.current.querySelectorAll(FOCUSABLE)).filter(
      (n) => n instanceof HTMLElement && !n.closest('[inert]'),
    )
    if (!nodes.length) return
    const first = /** @type {HTMLElement} */ (nodes[0])
    const last = /** @type {HTMLElement} */ (nodes[nodes.length - 1])
    const active = document.activeElement
    if (e.shiftKey && (active === first || active === titleRef.current)) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && active === last) {
      e.preventDefault()
      first.focus()
    }
  }

  const open_ = summary?.counts?.open || null
  const openCount = open_ ? Number(open_.critical || 0) + Number(open_.warning || 0) : null
  const asOf = formatTime(lastGoodAt || summary?.as_of, i18n.language)

  const openRow = (item) => {
    setOpenId(String(item.id))
    setReturnTo(String(item.id))
    onItemOpened?.(item)
  }

  const body = openItem ? (
    <AlertDetail
      item={openItem}
      canAct={canAct}
      readOnly={readOnly}
      position={{ index: openIndex + 1, total: flat.length }}
      onPrev={() => openIndex > 0 && setOpenId(String(flat[openIndex - 1].id))}
      onNext={() => openIndex < flat.length - 1 && setOpenId(String(flat[openIndex + 1].id))}
      onBack={() => setOpenId(null)}
      actions={actions}
    />
  ) : (
    <div className="flex-1 overflow-y-auto">
      {state === 'loading' ? (
        <div className="space-y-2 p-4" aria-busy="true">
          <div className="h-14 animate-pulse rounded bg-panel-sunk" aria-hidden />
          <div className="h-14 animate-pulse rounded bg-panel-sunk" aria-hidden />
          <p className="text-xs text-ink-slate">{t('console.bell.loading')}</p>
        </div>
      ) : null}
      {state === 'empty' ? (
        <div className="space-y-3 p-6">
          <p className="flex items-center gap-2 text-base font-semibold text-ink">
            <CircleCheckIcon className="size-5 text-ink-slate" aria-hidden />
            {t('console.bell.allClear')}
          </p>
          <p className="text-sm text-ink-slate">{t('console.bell.allClearAt', { time: formatTime(summary?.as_of, i18n.language) || '—' })}</p>
        </div>
      ) : null}
      {(state === 'default' || state === 'store-down') && groups.length ? (
        <div className={cn(readOnly && 'opacity-60')}>
          {groups.map((g) => {
            const expanded = !collapsed[g.group]
            const listId = `${id}-g-${g.group}`
            return (
              <div key={g.group} data-group={g.group}>
                <AlertGroupHeader
                  group={g.group}
                  count={g.items.length}
                  expanded={expanded}
                  controls={listId}
                  onToggle={() => setCollapsed((c) => ({ ...c, [g.group]: expanded }))}
                />
                {expanded ? (
                  <ul id={listId} className="m-0 list-none p-0">
                    {g.items.map((it, i) => (
                      <AlertRow
                        key={it.id}
                        item={it}
                        onOpen={openRow}
                        actions={actions}
                        readOnly={readOnly}
                        showPageLink={links.alertsPage}
                        posinset={i + 1}
                        setsize={g.items.length}
                      />
                    ))}
                  </ul>
                ) : null}
              </div>
            )
          })}
        </div>
      ) : null}
      {state !== 'loading' && summary?.unchecked_checks?.length ? (
        <div className="border-t border-seam p-4">
          <h3 className="m-0 flex items-center gap-1.5 text-xs font-semibold text-ink-slate">
            <CircleDashedIcon className="size-3.5" aria-hidden />
            {t('console.bell.uncheckedTitle')}
          </h3>
          <ul className="mt-2 space-y-1 text-xs text-ink-slate">
            {summary.unchecked_checks.map((c) => (
              <li key={c.id}>
                {c.label} · {t(`console.bell.uncheckedReason.${c.reason}`, { defaultValue: c.reason })}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  )

  const sheet = (
    <div ref={setHost} data-bell-root>
      <div className="fixed inset-0 z-40 bg-[var(--scrim)]" aria-hidden onClick={onClose} />
      <div
        ref={dialogRef}
        id={id}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
        className="fixed inset-y-0 end-0 z-50 flex w-[min(448px,100vw)] flex-col border-s border-seam bg-panel text-ink shadow-xl"
      >
        <div className="space-y-2 border-b border-seam px-4 py-3">
          <div className="flex items-center gap-2">
            <h2 id={titleId} ref={titleRef} tabIndex={-1} className={cn('m-0 text-lg font-semibold', FOCUS_RING)}>
              {t('console.bell.title')}
            </h2>
            {openCount != null ? <span className="text-xs text-ink-slate tabular-nums">{openCount}</span> : null}
            <div className="ms-auto flex items-center gap-1">
              <button
                type="button"
                disabled={readOnly || busyAll || state === 'loading'}
                onClick={async () => {
                  setBusyAll(true)
                  try {
                    await actions.markAllRead()
                  } catch {
                    /* the next poll shows the true state */
                  } finally {
                    setBusyAll(false)
                  }
                }}
                className={cn(
                  'inline-flex h-8 items-center gap-1 rounded-md px-2 text-xs font-medium text-petrol hover:bg-petrol-wash disabled:cursor-not-allowed disabled:text-ink-faint disabled:hover:bg-transparent',
                  FOCUS_RING,
                )}
              >
                <CheckCheckIcon className="size-4" aria-hidden />
                {t('console.bell.markAllRead')}
              </button>
              {links.howOften ? (
                <Link to="/alerts?tab=how-often" className={HEADER_BTN} aria-label={t('console.bell.settings')} onClick={onClose}>
                  <SettingsIcon className="size-4" aria-hidden />
                </Link>
              ) : null}
              <button type="button" className={HEADER_BTN} aria-label={t('console.bell.close')} onClick={onClose}>
                <XIcon className="size-4" aria-hidden />
              </button>
            </div>
          </div>
          {open_ ? (
            <p data-bell-counts className="flex flex-wrap gap-2 text-xs">
              <span className="rounded-full bg-block-wash px-2 py-0.5 font-medium text-block">
                {t('console.bell.countChip.critical', { count: Number(open_.critical || 0) })}
              </span>
              <span className="rounded-full bg-safe-wash px-2 py-0.5 font-medium text-safe">
                {t('console.bell.countChip.warning', { count: Number(open_.warning || 0) })}
              </span>
              <span className="rounded-full bg-panel-sunk px-2 py-0.5 font-medium text-ink-slate">
                {t('console.bell.countChip.info', { count: Number(open_.info || 0) })}
              </span>
            </p>
          ) : null}
          <div role="group" aria-label={t('console.bell.filterLabel')} className="flex flex-wrap gap-1.5">
            {filters.map((f) => (
              <button
                key={f.id}
                type="button"
                aria-pressed={filter === f.id}
                onClick={() => setFilter(f.id)}
                className={cn(
                  CHIP,
                  filter === f.id ? 'border-petrol bg-petrol-wash text-petrol' : 'border-seam-strong bg-panel text-ink',
                )}
              >
                {t(`console.bell.filter.${f.id}`)}
              </button>
            ))}
          </div>
          {readOnly ? (
            <div className="rounded-md bg-block-wash p-2 text-xs text-ink">
              <p className="m-0 flex items-center gap-1.5 font-semibold text-block">
                <DatabaseIcon className="size-3.5" aria-hidden />
                {t('tileValue.unreachable')}
              </p>
              <p className="m-0 mt-1 text-ink-slate">{t('console.bell.readOnlyBody')}</p>
              <p className="m-0 mt-1 text-ink-slate">
                {asOf ? t('console.bell.readOnly', { time: asOf }) : t('console.bell.readOnlyNoTime')}
              </p>
              {onRetry ? (
                <button
                  type="button"
                  onClick={onRetry}
                  className={cn('mt-2 inline-flex h-7 items-center gap-1 rounded-md border border-seam-strong bg-panel px-2.5 text-xs font-medium text-ink hover:bg-panel-sunk', FOCUS_RING)}
                >
                  <RotateCwIcon className="size-3.5" aria-hidden />
                  {t('console.kpi.retry')}
                </button>
              ) : null}
            </div>
          ) : summary?.stale ? (
            <p className="m-0 text-xs text-ink-slate">
              {summary?.as_of
                ? t('console.bell.checksStale', { time: formatTime(summary.as_of, i18n.language) })
                : t('console.bell.checksNever')}
            </p>
          ) : null}
        </div>

        {body}

        <div className="flex items-center justify-between border-t border-seam px-4 py-3 text-xs">
          {links.alertsPage ? (
            <Link to="/alerts" onClick={onClose} className={cn('inline-flex items-center gap-1 font-medium text-petrol hover:underline', FOCUS_RING)}>
              {t('console.bell.footerOpen')}
              <ArrowRightIcon className="size-3.5 rtl:rotate-180" aria-hidden />
            </Link>
          ) : (
            <span />
          )}
          <span className="text-ink-slate">{t('console.bell.footerPoll')}</span>
        </div>
      </div>
    </div>
  )

  return createPortal(sheet, document.body)
}
