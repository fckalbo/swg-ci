import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { getEdition } from '@/shared/lib/adminApi.js'
import { editionModuleState } from '@/app/editionModules.js'

/** How long the menu waits for GET /admin/edition before it shows everything (fail open). */
export const EDITION_WAIT_MS = 1500

const EditionContext = createContext(null)

/**
 * Reads GET /admin/edition once after sign-in. Pages of modules the edition does not have are
 * hidden. While the answer is pending or when the call fails nothing is hidden (the server
 * still refuses with 409 module_off); `ready` turns true on the first answer or after a short wait.
 * @param {{ children: import('react').ReactNode }} props
 */
export function EditionProvider({ children }) {
  const { hydrated, user } = useAuth()
  const signedIn = Boolean(hydrated && user)
  const q = useQuery({
    queryKey: ['admin', 'edition'],
    queryFn: getEdition,
    enabled: signedIn,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
  })
  const [waited, setWaited] = useState(false)

  useEffect(() => {
    if (!signedIn) return undefined
    const timer = window.setTimeout(() => setWaited(true), EDITION_WAIT_MS)
    return () => window.clearTimeout(timer)
  }, [signedIn])

  const value = useMemo(() => {
    const data = q.isSuccess ? q.data : null
    const moduleState = editionModuleState(data)
    return {
      ready: q.isSuccess || q.isError || waited,
      data,
      isError: q.isError,
      moduleState,
      isModuleOn: (id) => moduleState(id) === 'on',
    }
  }, [q.isSuccess, q.isError, q.data, waited])

  return <EditionContext.Provider value={value}>{children}</EditionContext.Provider>
}

const FAIL_OPEN = { ready: true, data: null, isError: false, moduleState: () => 'on', isModuleOn: () => true }

/** @returns {{ ready: boolean, data: object | null, isError: boolean, moduleState: (id: string) => 'on' | 'off' | 'absent', isModuleOn: (id: string) => boolean }} */
export function useEdition() {
  return useContext(EditionContext) ?? FAIL_OPEN
}
