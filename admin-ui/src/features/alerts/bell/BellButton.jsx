import { BellIcon, BellOffIcon } from 'lucide-react'
import { forwardRef } from 'react'
import { useTranslation } from 'react-i18next'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'
import { bellBadge, bellPhrase } from './bellModel.js'

const BADGE_TONE = {
  critical: 'bg-block-fill',
  warning: 'bg-safe-fill',
}

/**
 * Top-bar bell (spec §3.3, §6). Badge = open problems (critical + warning), coloured by the worst
 * severity; info alone = a dot; inbox unreachable = no number and the phrase says unreachable. The full phrase is the accessible name and
 * sits in a polite status region (it only changes when the phrase changes, not on every poll).
 *
 * @param {{
 *   summary: any,
 *   expanded: boolean,
 *   onToggle: () => void,
 *   controlsId: string,
 *   pending?: boolean,
 * }} props
 */
const BellButton = forwardRef(function BellButton({ summary, expanded, onToggle, controlsId, pending = false }, ref) {
  const { t } = useTranslation()
  const badge = bellBadge(summary)
  const phrase = bellPhrase(t, summary, { pending })
  const Icon = badge.available ? BellIcon : BellOffIcon
  return (
    <span className="relative inline-flex">
      <button
        ref={ref}
        type="button"
        onClick={onToggle}
        aria-haspopup="dialog"
        aria-expanded={expanded}
        aria-controls={controlsId}
        aria-label={phrase}
        title={phrase}
        className={cn(
          'relative inline-flex size-8 items-center justify-center rounded-md text-ink-slate hover:bg-panel-sunk hover:text-ink',
          expanded && 'bg-petrol-wash text-petrol',
          FOCUS_RING,
        )}
      >
        <Icon className="size-5" aria-hidden />
        {badge.count && badge.tone ? (
          <span
            data-bell-badge
            data-tone={badge.tone}
            aria-hidden
            className={cn(
              'absolute -top-1 -end-1 min-w-4 rounded-full px-1 text-center text-[10px] leading-4 font-semibold text-[var(--on-fill)] tabular-nums',
              BADGE_TONE[badge.tone],
            )}
          >
            {badge.count > 99 ? '99+' : String(badge.count)}
          </span>
        ) : null}
        {badge.dot ? (
          <span data-bell-dot aria-hidden className="absolute top-0.5 end-0.5 size-2 rounded-full bg-ink-slate" />
        ) : null}
      </button>
      <span role="status" className="sr-only">
        {phrase}
      </span>
    </span>
  )
})

export default BellButton
