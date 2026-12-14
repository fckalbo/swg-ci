import { cn } from '@/lib/utils'

/**
 * Labelled text field. Set `mono` for hostnames and patterns.
 * @param {{
 *   id: string,
 *   label?: string,
 *   hint?: string,
 *   error?: string,
 *   mono?: boolean,
 *   leading?: import('react').ReactNode,
 *   className?: string,
 * } & import('react').InputHTMLAttributes<HTMLInputElement>} props
 */
export function Field({ id, label, hint, error, mono = false, leading, className, ...props }) {
  const describedBy = error ? `${id}-error` : hint ? `${id}-hint` : undefined
  return (
    <div className={cn('flex flex-col gap-1.5', className)}>
      {label ? (
        <label htmlFor={id} className="text-[0.8125rem] font-medium text-ink">
          {label}
        </label>
      ) : null}
      <div className="relative">
        {leading ? (
          <span className="pointer-events-none absolute inset-y-0 start-3 flex items-center text-ink-faint" aria-hidden>
            {leading}
          </span>
        ) : null}
        <input
          id={id}
          dir={mono ? 'ltr' : undefined}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          className={cn(
            'w-full rounded-md border bg-panel py-[9px] pe-3 text-sm text-ink placeholder:text-ink-faint disabled:cursor-not-allowed disabled:bg-panel-sunk disabled:opacity-60',
            leading ? 'ps-9' : 'ps-3',
            mono && 'font-mono text-[0.8125rem]',
            error ? 'border-block' : 'border-seam-strong',
            'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol',
          )}
          {...props}
        />
      </div>
      {error ? (
        <p id={`${id}-error`} className="text-xs text-block">
          {error}
        </p>
      ) : hint ? (
        <p id={`${id}-hint`} className="text-xs text-ink-slate">
          {hint}
        </p>
      ) : null}
    </div>
  )
}
