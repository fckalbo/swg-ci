import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Button } from './Button.jsx'

/**
 * Skeleton rows for a table that is still loading. Never a spinner.
 * @param {{ rows?: number, columns?: number, label?: string }} props
 */
export function TableSkeleton({ rows = 4, columns = 4, label }) {
  const { t } = useTranslation()
  return (
    <div role="status" aria-busy="true" aria-label={label || t('ksar.loading')} className="overflow-hidden rounded-lg border border-seam bg-panel">
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="flex gap-3 border-t border-seam px-3 py-3 first:border-t-0">
          {Array.from({ length: columns }, (_, column) => (
            <div key={column} className="h-4 flex-1 animate-pulse rounded bg-panel-sunk" />
          ))}
        </div>
      ))}
    </div>
  )
}

/** @param {{ children: import('react').ReactNode, className?: string }} props */
export function Table({ children, className }) {
  return <div className={cn('flex flex-col gap-3', className)}>{children}</div>
}

/** @param {{ children: import('react').ReactNode, className?: string }} props */
export function TableToolbar({ children, className }) {
  return <div className={cn('flex flex-wrap items-center gap-2', className)}>{children}</div>
}

/** @param {{ children: import('react').ReactNode, label: string }} props */
export function TableFrame({ children, label }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-seam bg-panel">
      <table aria-label={label} className="w-full border-collapse text-start text-[0.8125rem] text-ink">
        {children}
      </table>
    </div>
  )
}

/** @param {{ children: import('react').ReactNode }} props */
export function TableHead({ children }) {
  return <thead className="bg-panel-sunk text-xs font-medium text-ink-slate">{children}</thead>
}

/**
 * @param {{ selected?: boolean, children: import('react').ReactNode } & import('react').HTMLAttributes<HTMLTableRowElement>} props
 */
export function TableRow({ selected = false, className, children, ...props }) {
  return (
    <tr
      aria-selected={selected || undefined}
      data-selected={selected ? 'true' : 'false'}
      className={cn('border-t border-seam', selected && 'bg-petrol-wash', className)}
      {...props}
    >
      {children}
    </tr>
  )
}

/**
 * Host cells (domains, patterns) use JetBrains Mono.
 * @param {{ host?: boolean, header?: boolean, children?: import('react').ReactNode, className?: string }} props
 */
export function TableCell({ host = false, header = false, className, children, ...props }) {
  const Tag = header ? 'th' : 'td'
  return (
    <Tag
      scope={header ? 'col' : undefined}
      dir={host ? 'ltr' : undefined}
      className={cn('px-3 py-2.5 text-start align-middle', host && 'font-mono text-[0.8125rem]', className)}
      {...props}
    >
      {children}
    </Tag>
  )
}

/**
 * @param {{ from: number, to: number, total: number, onPrevious?: () => void, onNext?: () => void, note?: string }} props
 */
export function TablePager({ from, to, total, onPrevious, onNext, note }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 text-[0.8125rem] text-ink-slate">
      <p className="tabular-nums">
        {t('ksar.showing', { from, to, total })}
        {note ? <span className="ms-2">{note}</span> : null}
      </p>
      <div className="flex gap-2">
        <Button variant="secondary" onClick={onPrevious} disabled={!onPrevious}>
          {t('ksar.previous')}
        </Button>
        <Button variant="secondary" onClick={onNext} disabled={!onNext}>
          {t('ksar.next')}
        </Button>
      </div>
    </div>
  )
}
