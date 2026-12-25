import { cn } from '@/lib/utils'

const tones = {
  allow: 'bg-allow-wash text-allow',
  block: 'bg-block-wash text-block',
  safe: 'bg-safe-wash text-safe',
  neutral: 'bg-panel-sunk text-ink-slate',
  accent: 'bg-petrol-wash text-petrol',
  info: 'bg-sev-info-wash text-sev-info',
  selected: 'border border-[var(--chip-selected-edge)] bg-[var(--chip-selected-bg)] text-[var(--chip-selected-fg)]',
  'not-measured': 'border border-dashed border-not-measured-stroke bg-not-measured-wash text-not-measured',
}

/**
 * Verdict or rule chip. Green, red and amber are verdicts; petrol is the accent (forced).
 * `info` is neutral slate, `selected` is the W8 pale-petrol selection, `not-measured` is grey and dashed.
 * @param {{ tone?: 'allow' | 'block' | 'safe' | 'neutral' | 'accent' | 'info' | 'selected' | 'not-measured', className?: string, children: import('react').ReactNode }} props
 */
export function Chip({ tone = 'neutral', className, children }) {
  return (
    <span
      data-tone={tone}
      className={cn(
        'inline-flex items-center gap-1.5 rounded px-[9px] py-[3px] text-xs font-medium',
        tones[tone] || tones.neutral,
        className,
      )}
    >
      <span className="size-[7px] shrink-0 rounded-full bg-current" aria-hidden />
      {children}
    </span>
  )
}
