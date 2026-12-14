import { CheckIcon, ClockIcon, MinusIcon, ShieldIcon, XIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

const variants = {
  passed: { arch: 'border border-seam-strong bg-panel-sunk text-ink-slate', Icon: CheckIcon },
  'decided-block': { arch: 'border-2 border-block bg-block-wash text-block', Icon: XIcon },
  'decided-allow': { arch: 'border-2 border-allow bg-allow-wash text-allow', Icon: CheckIcon },
  timeout: { arch: 'border-2 border-safe bg-safe-wash text-safe', Icon: ClockIcon },
  skipped: { arch: 'border border-seam-strong bg-panel-sunk text-ink-slate', Icon: MinusIcon, dim: true },
  'verdict-block': { arch: 'border-2 border-block-fill bg-block-fill text-[var(--on-fill)]', Icon: ShieldIcon },
  'verdict-allow': { arch: 'border-2 border-allow-fill bg-allow-fill text-[var(--on-fill)]', Icon: ShieldIcon },
  'verdict-safe': { arch: 'border-2 border-safe-fill bg-safe-fill text-[var(--on-fill)]', Icon: ShieldIcon },
}

/**
 * One arch in the gate passage.
 * @param {{ variant?: keyof typeof variants, label?: string, note?: string }} props
 */
export function Gate({ variant = 'passed', label, note }) {
  const spec = variants[variant] || variants.passed
  const Icon = spec.Icon
  return (
    <div className={cn('flex w-[7.5rem] shrink-0 flex-col items-center gap-1 text-center', spec.dim && 'opacity-45')} data-variant={variant}>
      <span className={cn('ksar-arch', spec.arch)} aria-hidden>
        <Icon className="size-4" />
      </span>
      {label ? <span className="text-[0.8125rem] font-semibold text-ink">{label}</span> : null}
      {note ? <span className="text-xs text-ink-slate">{note}</span> : null}
    </div>
  )
}

export const GATE_VARIANTS = Object.keys(variants)
