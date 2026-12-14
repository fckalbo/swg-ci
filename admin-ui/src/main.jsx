import { StrictMode, Suspense } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { createRoot } from 'react-dom/client'
import { Providers } from './app/Providers.jsx'
import './index.css'
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <Providers>
      <Suspense fallback={<div className="p-6"><Skeleton className="mb-4 h-8 w-48" /><Skeleton className="h-64 w-full" /></div>}>
        <App />
      </Suspense>
    </Providers>
  </StrictMode>,
)
