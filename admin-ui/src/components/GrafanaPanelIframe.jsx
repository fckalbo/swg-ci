import { useEffect, useState } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

const LOAD_TIMEOUT_MS = 15_000

/**
 * Grafana solo-panel iframe with loading skeleton and timeout fallback when Grafana is unreachable.
 * @param {{ title: string, src: string, className?: string, frameClassName?: string }} props
 */
export function GrafanaPanelIframe({ title, src, className, frameClassName = 'h-44' }) {
  const [loaded, setLoaded] = useState(false)
  const [timedOut, setTimedOut] = useState(false)

  useEffect(() => {
    setLoaded(false)
    setTimedOut(false)
    if (!src) return undefined
    const timer = window.setTimeout(() => setTimedOut(true), LOAD_TIMEOUT_MS)
    return () => window.clearTimeout(timer)
  }, [src])

  function handleLoad() {
    setLoaded(true)
    setTimedOut(false)
  }

  return (
    <div className={cn('bg-muted/30 relative overflow-hidden rounded-lg border', className)}>
      {!loaded && !timedOut ? (
        <Skeleton className={cn('absolute inset-0 rounded-none', frameClassName)} aria-hidden />
      ) : null}
      {timedOut && !loaded ? (
        <div
          className={cn(
            'text-muted-foreground flex flex-col items-center justify-center gap-1 px-4 text-center text-xs',
            frameClassName,
          )}
          role="status"
        >
          <p className="text-foreground font-medium">Grafana panel unavailable</p>
          <p>
            Confirm Grafana is running and reachable at the admin nginx{' '}
            <code className="text-[10px]">/grafana/</code> path.
          </p>
        </div>
      ) : null}
      <iframe
        title={title}
        src={src}
        className={cn(
          'w-full border-0',
          frameClassName,
          !loaded && !timedOut ? 'opacity-0' : 'opacity-100',
        )}
        loading="lazy"
        referrerPolicy="no-referrer-when-downgrade"
        onLoad={handleLoad}
      />
    </div>
  )
}
