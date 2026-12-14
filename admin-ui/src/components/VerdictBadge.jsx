import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'

/** @param {{ verdict?: string | null, className?: string }} props */
export function VerdictBadge({ verdict, className }) {
  const { t } = useTranslation()
  const v = String(verdict || '').toLowerCase()
  const isBlock = v.startsWith('block')
  const isRbi = v === 'rbi'
  const isAllow = v === 'allow'

  let label = v || '—'
  if (isAllow) label = t('verdict.allow')
  else if (isBlock) label = t('verdict.block')
  else if (isRbi) label = t('verdict.rbi')

  const aria = `${t('verdict.label', { defaultValue: 'Verdict' })}: ${label}`

  return (
    <Badge
      aria-label={aria}
      variant="outline"
      className={cn(
        'font-medium tabular-nums',
        isAllow && 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
        isBlock && 'border-destructive/40 bg-destructive/10 text-destructive',
        isRbi && 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300',
        !isAllow && !isBlock && !isRbi && 'text-muted-foreground',
        className,
      )}
    >
      {label}
    </Badge>
  )
}
