import { useMemo } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { PEOPLE_DEV_QUERY_SEED } from './peopleDevSeed.js'

/** DEV-only: prefill TanStack Query cache for /dev/people screenshots. */
export function PeopleDevQuery({ children }) {
  const client = useMemo(() => {
    const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
    for (const [key, data] of PEOPLE_DEV_QUERY_SEED) {
      qc.setQueryData(key, data)
    }
    return qc
  }, [])
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}
