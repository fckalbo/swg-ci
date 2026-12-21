import { useEffect, useId, useRef, useState } from 'react'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import BellButton from './BellButton.jsx'
import BellPanel from './BellPanel.jsx'
import { useInboxActions, useInboxList, useInboxSummary } from './useInbox.js'

/**
 * W8 bell, end to end over the W8C-1 inbox (spec §3.3-§3.7, §8).
 *
 * - Shown where the shared shell gate offers it (`shellSurfaceAccess().notificationBell`): the client
 *   only hides; the server scopes the rows per role (notifications/scope.py) and refuses the rest.
 * - Acknowledge / close follow the shared capability `alerts.acknowledge` (server `admin`).
 * - Polls `/inbox/summary` (30 s); loads `/inbox` only while the panel is open.
 * - When the store goes down the last good list stays (dimmed) with its time; actions pause.
 */
export default function ConsoleBell() {
  const auth = useAuth()
  const surfaces = shellSurfaceAccess(auth)
  const offered = Boolean(surfaces.notificationBell)
  // Links out of the panel follow the same shared gates as the pages they open (no dead links).
  const links = {
    alertsPage: Boolean(surfaces.alerts),
    howOften: Boolean('alertsHowOften' in surfaces ? surfaces.alertsHowOften : surfaces.alerts),
  }
  const canAct = canPerform(auth, 'alerts.acknowledge')
  const [open, setOpen] = useState(false)
  const panelId = useId()
  const buttonRef = useRef(/** @type {HTMLButtonElement | null} */ (null))
  const wasOpen = useRef(false)

  const summaryQ = useInboxSummary({ enabled: offered })
  const listQ = useInboxList({ enabled: offered && open })
  const actions = useInboxActions()

  const lastGood = useRef(/** @type {{ items: any[], at: number | null }} */ ({ items: [], at: null }))
  if (listQ.data?.available && Array.isArray(listQ.data.items)) {
    lastGood.current = { items: listQ.data.items, at: listQ.dataUpdatedAt }
  } else if (!lastGood.current.items.length && summaryQ.data?.available && Array.isArray(summaryQ.data.top)) {
    lastGood.current = { items: summaryQ.data.top, at: summaryQ.dataUpdatedAt }
  }
  const lastGoodAt = summaryQ.data?.available ? null : lastGood.current.at

  // Esc / close: focus goes back to the bell (after the sheet released the inert page).
  useEffect(() => {
    if (wasOpen.current && !open) buttonRef.current?.focus?.()
    wasOpen.current = open
  }, [open])

  if (!offered) return null

  const listAnswered = listQ.data?.available === true
  const items = listAnswered ? listQ.data.items : lastGood.current.items

  return (
    <>
      <BellButton
        ref={buttonRef}
        summary={summaryQ.data}
        expanded={open}
        controlsId={panelId}
        pending={summaryQ.isPending}
        onToggle={() => setOpen((v) => !v)}
      />
      <BellPanel
        id={panelId}
        open={open}
        onClose={() => setOpen(false)}
        summary={summaryQ.data}
        items={items}
        isError={summaryQ.isError}
        isLoading={summaryQ.isPending || (open && listQ.isPending && !items.length)}
        canAct={canAct}
        actions={actions}
        lastGoodAt={lastGoodAt}
        links={links}
        onRetry={() => {
          summaryQ.refetch()
          if (open) listQ.refetch()
        }}
        onItemOpened={(item) => {
          if (item?.read === false && summaryQ.data?.available) actions.markRead(String(item.id)).catch(() => {})
        }}
      />
    </>
  )
}
