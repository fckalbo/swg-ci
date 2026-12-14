import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from 'next-themes'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { AuthProvider } from './AuthContext.jsx'
import { EditionProvider } from './EditionContext.jsx'
import '@/i18n/index.js'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

/**
 * Root provider stack: theme, router, React Query, auth session, and edition modules.
 * @param {{ children: import('react').ReactNode }} props
 */
export function Providers({ children }) {
  return (
    <ThemeProvider attribute="class" defaultTheme="light" enableSystem={false} storageKey="swg-ui-theme">
      <BrowserRouter>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <EditionProvider>
              <ToastProvider>{children}</ToastProvider>
            </EditionProvider>
          </AuthProvider>
        </QueryClientProvider>
      </BrowserRouter>
    </ThemeProvider>
  )
}
