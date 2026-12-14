import { lazy, Suspense } from 'react'
import { useTranslation } from 'react-i18next'
import { Skeleton } from '@/components/ui/skeleton'

function PageFallback() {
  const { t } = useTranslation()
  return (
    <div className="p-6" role="status" aria-label={t('ksar.loading')}>
      <Skeleton className="mb-4 h-8 w-48" />
      <Skeleton className="h-64 w-full" />
    </div>
  )
}

/** @param {() => Promise<{ default: import('react').ComponentType }>} factory */
export function lazyPage(factory) {
  const Page = lazy(factory)
  return function LazyRoute() {
    return (
      <Suspense fallback={<PageFallback />}>
        <Page />
      </Suspense>
    )
  }
}
