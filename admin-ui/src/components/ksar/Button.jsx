import { cn } from '@/lib/utils'

const focus =
  'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol'

const variants = {
  primary: 'border border-transparent bg-petrol-fill text-[var(--on-fill)] hover:bg-[var(--petrol-fill-hover)]',
  secondary: 'border border-seam-strong bg-panel text-ink hover:bg-panel-sunk',
  ghost: 'border border-transparent bg-transparent text-ink-slate hover:bg-petrol-wash hover:text-ink',
  danger: 'border border-transparent bg-block-fill text-[var(--on-fill)] hover:opacity-90',
  'danger-outline': 'border border-block bg-panel text-block hover:bg-block-wash',
}

/**
 * Ksar button. One primary per decision area; solid danger only inside a confirmation.
 * @param {{ variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-outline', className?: string, type?: 'button' | 'submit' | 'reset' } & import('react').ButtonHTMLAttributes<HTMLButtonElement>} props
 */
export function Button({ variant = 'primary', className, type = 'button', ...props }) {
  return (
    <button
      type={type}
      data-variant={variant}
      className={cn(
        'inline-flex min-h-9 items-center justify-center gap-2 rounded-md px-3.5 py-[9px] text-sm font-medium transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-50',
        focus,
        variants[variant] || variants.primary,
        className,
      )}
      {...props}
    />
  )
}
