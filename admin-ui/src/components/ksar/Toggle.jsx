import { cn } from '@/lib/utils'

/**
 * @param {{ checked: boolean, onChange: (checked: boolean) => void, label: string, id?: string, disabled?: boolean }} props
 */
export function Toggle({ checked, onChange, label, id, disabled = false }) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="inline-flex items-center gap-2 rounded-md text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol disabled:cursor-not-allowed disabled:opacity-50"
    >
      <span
        className={cn('relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors', checked ? 'bg-petrol-fill' : 'bg-seam-strong')}
        aria-hidden
      >
        <span
          className={cn(
            'absolute top-0.5 size-4 rounded-full bg-panel shadow-[var(--shadow-segment)] transition-all',
            checked ? 'start-4' : 'start-0.5',
          )}
        />
      </span>
      <span>{label}</span>
    </button>
  )
}
