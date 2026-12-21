import { ChevronDownIcon, CircleAlertIcon, InfoIcon, TriangleAlertIcon, UserRoundIcon, CircleCheckIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'

export const GROUP_ICON = {
  critical: CircleAlertIcon,
  warning: TriangleAlertIcon,
  info: InfoIcon,
  handled: UserRoundIcon,
  resolved: CircleCheckIcon,
}

/** Severity words carry the colour; info / handled / resolved stay neutral (spec §2, RT5). */
export const GROUP_TONE = {
  critical: 'text-block',
  warning: 'text-safe',
  info: 'text-ink-slate',
  handled: 'text-ink-slate',
  resolved: 'text-ink-slate',
}

/**
 * 32 px group header: an h3 holding a toggle button (spec §3.6, §6).
 * @param {{ group: string, count: number, expanded: boolean, onToggle: () => void, controls?: string }} props
 */
export default function AlertGroupHeader({ group, count, expanded, onToggle, controls }) {
  const { t } = useTranslation()
  const Icon = GROUP_ICON[/** @type {keyof typeof GROUP_ICON} */ (group)] || InfoIcon
  return (
    <h3 className="sticky top-0 z-[1] m-0 border-b border-seam bg-panel-sunk">
      <button
        type="button"
        aria-expanded={expanded}
        aria-controls={controls}
        onClick={onToggle}
        className={cn('flex h-8 w-full items-center gap-2 px-4 text-start text-xs font-semibold', FOCUS_RING)}
      >
        <Icon className={cn('size-3.5', GROUP_TONE[/** @type {keyof typeof GROUP_TONE} */ (group)])} aria-hidden />
        <span className={GROUP_TONE[/** @type {keyof typeof GROUP_TONE} */ (group)]}>{t(`console.bell.group.${group}`)}</span>
        <span className="text-ink-slate tabular-nums">{count}</span>
        <ChevronDownIcon
          className={cn('ms-auto size-4 text-ink-slate transition-transform', !expanded && '-rotate-90 rtl:rotate-90')}
          aria-hidden
        />
      </button>
    </h3>
  )
}
