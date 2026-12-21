import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { consoleGate } from '@/app/consoleRoles.js'
import { api } from '@/shared/lib/api.js'

/**
 * W8 console switch (Wave 6 release, founder ruling "Keep it, hidden"). The sidecar serves the W8
 * console only when SWG_CONSOLE_W8 is set (sidecar/app/console_switch.py, off by default) and says so on
 * GET /api/user/console (require_role("console")): {w8: boolean}.
 *
 * Fail closed: only an explicit {w8: true} is "on". False, a missing field, an error, a 404 from an older
 * sidecar, a session without a console role or a read still pending after CONSOLE_W8_WAIT_MS are "off"
 * (the classic console), never a broken page.
 *
 * A live flip of the flag takes effect without a reload: the answer is fresh for CONSOLE_W8_STALE_MS,
 * then a window focus or a reconnect reads it again. No answer yet (first load) is off; an error (404,
 * 403, 503, network) is off. A background read keeps the last confirmed answer until the new one arrives,
 * so an open W8 page (and an unsaved edit) is not swapped out; the server gate still refuses switched
 * routes, so a stale "on" can only give honest 404 widgets, never data.
 */
export const CONSOLE_STATE_URL = '/api/user/console'
export const CONSOLE_W8_KEY = ['console', 'w8']
/** How long "/" waits for the answer before it shows the classic console. */
export const CONSOLE_W8_WAIT_MS = 1500
/** How long an answer is fresh. After that a window focus or a reconnect reads the switch again. */
export const CONSOLE_W8_STALE_MS = 60_000

/** Role-view tile reads that exist only with the W8 console on (sidecar SWITCHED routes). */
export const W8_ONLY_TILE_ROUTES = new Set(['GET /api/dashboard/top-subjects'])

/**
 * With the console off a role-view tile that reads a W8-only route is "not measured" (as before W8C-4
 * round 4) instead of calling a route that answers 404.
 * @template {{ api?: { route: string }, notMeasured?: string }} T
 * @param {T} tile
 * @returns {T}
 */
export function withoutW8Read(tile) {
  if (!tile?.api || !W8_ONLY_TILE_ROUTES.has(tile.api.route)) return tile
  const { api: _api, ...rest } = tile
  void _api
  return /** @type {T} */ ({ ...rest, notMeasured: 'Read by the new console, which is off on this appliance (SWG_CONSOLE_W8)' })
}

/** @returns {{ ready: boolean, on: boolean }} */
export function useConsoleW8() {
  const auth = useAuth()
  const enabled = Boolean(auth?.hydrated && auth?.user && consoleGate(auth))
  const q = useQuery({
    queryKey: CONSOLE_W8_KEY,
    queryFn: async () => (await api.get(CONSOLE_STATE_URL)).data,
    enabled,
    staleTime: CONSOLE_W8_STALE_MS,
    retry: false,
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
  })
  const [waited, setWaited] = useState(false)
  useEffect(() => {
    if (!enabled) return undefined
    const timer = window.setTimeout(() => setWaited(true), CONSOLE_W8_WAIT_MS)
    return () => window.clearTimeout(timer)
  }, [enabled])
  // isSuccess stays true during a background read (last confirmed answer); a failed read is isError.
  const on = Boolean(enabled && q.isSuccess && !q.isError && q.data?.w8 === true)
  return { ready: !enabled || q.isSuccess || q.isError || waited, on }
}
