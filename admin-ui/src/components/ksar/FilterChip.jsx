import { cn } from '@/lib/utils'

const focus =
  'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol'

/**
 * Toolbar filter. Selected is pale petrol with petrol text and a 1 px petrol edge (W8 D3); idle is a white outline.
 * @param {{ selected?: boolean, count?: number | string, children: import('react').ReactNode } & import('react').ButtonHTMLAttributes<HTMLButtonElement>} props
 */
export function FilterChip({ selected = false, count, className, children, type = 'button', ...props }) {
  return (
    <button
      type={type}
      aria-pressed={selected}
      data-selected={selected ? 'true' : 'false'}
      className={cn(
        'inline-flex min-h-9 items-center gap-1.5 rounded-md px-3 py-1.5 text-[0.8125rem] font-medium tabular-nums',
        focus,
        selected
          ? 'border border-[var(--chip-selected-edge)] bg-[var(--chip-selected-bg)] text-[var(--chip-selected-fg)]'
          : 'border border-seam-strong bg-panel text-ink hover:bg-panel-sunk',
        className,
      )}
      {...props}
    >
      <span>{children}</span>
      {count != null ? <span>{count}</span> : null}
    </button>
  )
}
