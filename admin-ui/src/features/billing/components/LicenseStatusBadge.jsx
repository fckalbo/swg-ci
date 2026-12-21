import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'

const STATUS_STYLES = {
  ACTIVE: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-800 dark:text-emerald-300',
  GRACE: 'border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-300',
  EXPIRED: 'border-destructive/40 bg-destructive/15 text-destructive',
  INVALID: 'border-destructive/40 bg-destructive/15 text-destructive',
  UNVERIFIED: 'border-destructive/40 bg-destructive/15 text-destructive',
  MISSING: 'border-border bg-muted text-muted-foreground',
}

/**
 * Pill badge for deployment license state.
 * @param {{ status?: string, className?: string }} props
 */
export function LicenseStatusBadge({ status = 'MISSING', className }) {
  const key = String(status || 'MISSING').toUpperCase()
  const label = key.charAt(0) + key.slice(1).toLowerCase()
  return (
    <Badge
      variant="outline"
      className={cn('rounded-full px-3 py-1 text-xs font-semibold tracking-wide uppercase', STATUS_STYLES[key] ?? STATUS_STYLES.MISSING, className)}
    >
      {label}
    </Badge>
  )
}
