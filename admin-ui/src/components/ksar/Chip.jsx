import { cn } from '@/lib/utils'

const tones = {
  allow: 'bg-allow-wash text-allow',
  block: 'bg-block-wash text-block',
  safe: 'bg-safe-wash text-safe',
  neutral: 'bg-panel-sunk text-ink-slate',
  accent: 'bg-petrol-wash text-petrol',
}

/**
 * Verdict or rule chip. Green, red and amber are verdicts; petrol is the accent (forced).
 * @param {{ tone?: 'allow' | 'block' | 'safe' | 'neutral' | 'accent', className?: string, children: import('react').ReactNode }} props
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
