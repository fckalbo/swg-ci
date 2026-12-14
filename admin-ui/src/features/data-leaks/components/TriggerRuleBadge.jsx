import { cn } from '@/lib/utils'

/**
 * @param {{ rule?: string | null, className?: string }} props
 */
export function TriggerRuleBadge({ rule, className }) {
  const code = (rule || '').trim()
  if (!code) return <span className="text-ink-slate">—</span>
  return (
    <span className={cn('inline-flex rounded border border-seam bg-panel-sunk px-2 py-0.5 font-mono text-xs text-ink', className)}>
      {code}
    </span>
  )
}
