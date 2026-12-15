import { useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTheme } from 'next-themes'
import { useAuth } from '@/app/AuthContext.jsx'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import { api } from '@/shared/lib/api.js'
import { normalizeTheme } from '@/shared/lib/theme.js'

/**
 * Applies the user's saved theme from the sidecar once per login session.
 * Does not override manual header toggles (ThemeSync ran only on first preferences load).
 * Server GET /api/user/preferences is require_role("auditor") (user_prefs.py:94) —
 * skip the fetch for roles the API refuses (incl. soc).
 */
export function ThemeSync() {
  const auth = useAuth()
  const { isAuthenticated, hydrated, user } = auth
  const offered = shellSurfaceAccess(auth).preferences
  const { setTheme } = useTheme()
  const appliedFromServer = useRef(false)

  const { data } = useQuery({
    queryKey: ['user', 'preferences'],
    queryFn: async () => {
      const { data } = await api.get('/api/user/preferences')
      return data?.preferences ?? null
    },
    enabled: Boolean(hydrated && isAuthenticated && offered),
  })

  useEffect(() => {
    appliedFromServer.current = false
  }, [user?.username])

  useEffect(() => {
    if (appliedFromServer.current || !data) return
    const t = normalizeTheme(data.theme)
    setTheme(t)
    appliedFromServer.current = true
  }, [data, setTheme])

  return null
}
