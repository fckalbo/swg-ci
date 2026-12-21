import { EllipsisIcon, UserRoundIcon } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { Bdi, formatTime } from '@/shared/ui/Bdi.jsx'
import { GROUP_ICON, GROUP_TONE } from './AlertGroupHeader.jsx'
import { canSnooze, itemLink } from './bellModel.js'

const MENU_ITEM = cn(
  'flex w-full items-center rounded-sm px-3 py-1.5 text-start text-sm text-ink hover:bg-panel-sunk',
  FOCUS_RING,
)

/**
 * One alert row (spec §3.5): an <li> holding an open <button> and a separate ⋯ <button>; nothing nested.
 * Unread = ink dot + bold + hidden "unread". Snooze is never offered for System / settings alerts.
 *
 * @param {{
 *   item: any,
 *   onOpen: (item: any, el: HTMLElement) => void,
 *   actions: { markRead: (id: string) => any, markUnread: (id: string) => any, snooze: (id: string, d: '1h' | '1d') => any },
 *   readOnly: boolean,
 *   posinset: number,
 *   setsize: number,
 *   selected?: boolean,
 *   showPageLink?: boolean,
 * }} props
 */
export default function AlertRow({ item, onOpen, actions, readOnly, posinset, setsize, selected = false, showPageLink = true }) {
  const { t, i18n } = useTranslation()
  const [menuOpen, setMenuOpen] = useState(false)
  const menuId = useId()
  const menuRef = useRef(/** @type {HTMLDivElement | null} */ (null))
  const triggerRef = useRef(/** @type {HTMLButtonElement | null} */ (null))
  const unread = item.read === false
  const sevKey = ['critical', 'warning', 'info'].includes(item.severity) ? item.severity : 'info'
  const Icon = GROUP_ICON[/** @type {keyof typeof GROUP_ICON} */ (sevKey)]
  const title = String(item.title || item.name || item.id)
  const when = formatTime(item.last_seen, i18n.language)
  const category = item.category ? t(`console.bell.category.${item.category}`, { defaultValue: item.category }) : ''

  useEffect(() => {
    if (!menuOpen) return
    menuRef.current?.querySelector('button, a')?.focus?.()
  }, [menuOpen])

  const closeMenu = () => {
    setMenuOpen(false)
    triggerRef.current?.focus?.()
  }

  const copyLink = async () => {
    try {
      await navigator.clipboard?.writeText?.(`${window.location.origin}${itemLink(item.id)}`)
    } catch {
      /* clipboard refused: the Open full page link stays available */
    }
    closeMenu()
  }

  return (
    <li
      data-alert-id={item.id}
      aria-posinset={posinset}
      aria-setsize={setsize}
      className={cn('relative border-b border-seam', selected && 'bg-petrol-wash')}
    >
      <div className="flex min-h-[72px] items-start gap-1 pe-2">
        <button
          type="button"
          data-alert-open
          onClick={(e) => onOpen(item, e.currentTarget)}
          className={cn('flex min-w-0 flex-1 items-start gap-2 py-3 ps-4 text-start', FOCUS_RING)}
        >
          <span className="mt-1.5 flex w-2 shrink-0 justify-center" aria-hidden>
            {unread ? <span data-unread-dot className="size-2 rounded-full bg-ink" /> : null}
          </span>
          <Icon className={cn('mt-0.5 size-4 shrink-0', GROUP_TONE[/** @type {keyof typeof GROUP_TONE} */ (sevKey)])} aria-hidden />
          <span className="min-w-0 flex-1">
            <span className={cn('line-clamp-1 text-sm text-ink', unread ? 'font-semibold' : 'font-medium')}>
              <Bdi>{title}</Bdi>
            </span>
            {unread ? <span className="sr-only"> ({t('console.bell.unread')})</span> : null}
            {item.summary && item.summary !== title ? (
              <span className="line-clamp-1 text-xs text-ink-slate">{item.summary}</span>
            ) : null}
            <span className="mt-1 flex flex-wrap items-center gap-2 text-[0.7rem] text-ink-slate">
              {category ? <span className="rounded-sm bg-panel-sunk px-1.5 py-0.5 font-medium">{category}</span> : null}
              {when ? <Bdi ltr>{when}</Bdi> : null}
              {Number(item.count) > 1 ? <span>{t('console.bell.timesSeen', { count: item.count })}</span> : null}
              {item.state === 'acknowledged' && item.acked_by ? (
                <span className="inline-flex items-center gap-1">
                  <UserRoundIcon className="size-3" aria-hidden />
                  {t('console.bell.handledBy', { user: item.acked_by })}
                </span>
              ) : null}
              {item.snoozed_until ? (
                <span>{t('console.bell.snoozedUntil', { time: formatTime(item.snoozed_until, i18n.language) })}</span>
              ) : null}
            </span>
          </span>
        </button>
        <button
          ref={triggerRef}
          type="button"
          aria-label={t('console.bell.rowMenu', { title })}
          aria-expanded={menuOpen}
          aria-controls={menuOpen ? menuId : undefined}
          onClick={() => setMenuOpen((v) => !v)}
          className={cn('mt-2 inline-flex size-7 shrink-0 items-center justify-center rounded-md text-ink-slate hover:bg-panel-sunk', FOCUS_RING)}
        >
          <EllipsisIcon className="size-4" aria-hidden />
        </button>
      </div>
      {menuOpen ? (
        <div
          id={menuId}
          ref={menuRef}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              e.stopPropagation()
              closeMenu()
            }
          }}
          className="absolute end-2 top-11 z-10 w-60 rounded-md border border-seam bg-panel p-1 shadow-md"
        >
          <ul className="m-0 list-none p-0">
            {!readOnly ? (
              <li>
                <button
                  type="button"
                  className={MENU_ITEM}
                  onClick={() => {
                    if (unread) actions.markRead(item.id)
                    else actions.markUnread(item.id)
                    closeMenu()
                  }}
                >
                  {unread ? t('console.bell.markRead') : t('console.bell.markUnread')}
                </button>
              </li>
            ) : null}
            {!readOnly && canSnooze(item) ? (
              <>
                <li>
                  <button
                    type="button"
                    className={MENU_ITEM}
                    onClick={() => {
                      actions.snooze(item.id, '1h')
                      closeMenu()
                    }}
                  >
                    {t('console.bell.snooze1h')}
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    className={MENU_ITEM}
                    onClick={() => {
                      actions.snooze(item.id, '1d')
                      closeMenu()
                    }}
                  >
                    {t('console.bell.snooze1d')}
                  </button>
                </li>
              </>
            ) : null}
            {showPageLink ? (
              <>
                <li>
                  <button type="button" className={MENU_ITEM} onClick={copyLink}>
                    {t('console.bell.copyLink')}
                  </button>
                </li>
                <li>
                  <Link to={itemLink(item.id)} className={MENU_ITEM}>
                    {t('console.bell.openPage')}
                  </Link>
                </li>
              </>
            ) : null}
          </ul>
        </div>
      ) : null}
    </li>
  )
}
