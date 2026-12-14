import { cn } from '@/lib/utils'

const dots = {
  default: 'bg-ink-faint',
  success: 'bg-allow',
  danger: 'bg-block',
  warning: 'bg-safe',
  brand: 'bg-ink-faint',
}

/**
 * Summary figure. Health uses the verdict colours; there is no coloured side stripe.
 * @param {{
 *   label: string,
 *   value: string | number,
 *   hint?: string,
 *   icon?: import('react').ReactNode,
 *   tone?: 'default' | 'success' | 'danger' | 'warning' | 'brand',
 *   className?: string,
 * }} props
 */
export function KpiTile({ label, value, hint, icon, tone = 'default', className }) {
  return (
    <div className={cn('rounded-lg border border-seam bg-panel p-5 text-ink', className)}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="flex items-center gap-2 text-[0.75rem] font-medium text-ink-slate">
            <span className={cn('size-2 rounded-full', dots[tone] || dots.default)} aria-hidden />
            {label}
          </p>
          <p className="mt-2 text-[2rem] leading-none font-light text-ink tabular-nums">{value}</p>
          {hint ? <p className="mt-2 text-xs text-ink-slate">{hint}</p> : null}
        </div>
        {icon ? <div className="shrink-0 text-ink-slate">{icon}</div> : null}
      </div>
    </div>
  )
}
