import { CircleDashedIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { FOCUS_RING } from '@/components/KpiTile.jsx'
import { cn } from '@/lib/utils'

/** Green only for a real passed check; "not measured" / "not set up" are grey and dashed (spec §10). */
const DOT = {
  ok: 'bg-allow',
  warning: 'bg-safe',
  critical: 'bg-block',
}

/**
 * One item of the health strip (spec §3.11). The plane chip names one plane (Management or Data),
 * never a merged "Network" / "Appliance IP" label; `plane=null` shows no chip.
 *
 * @param {{
 *   status: 'ok' | 'warning' | 'critical' | 'not-measured' | 'not-set-up' | 'elsewhere' | 'loading' | 'error',
 *   label: string,
 *   plane: 'management' | 'data' | null,
 *   detail?: import('react').ReactNode,
 *   href?: string,
 * }} props
 */
export default function HealthStripItem({ status, label, plane, detail, href }) {
  const { t } = useTranslation()
  const grey = !(status in DOT)
  const statusWord = t(`console.health.status.${status}`)
  const inner = (
    <>
      <span className="flex items-center gap-1.5 text-xs font-semibold text-ink">
        {grey ? (
          <CircleDashedIcon className="size-3 text-ink-faint" aria-hidden />
        ) : (
          <span className={cn('size-2 rounded-full', DOT[/** @type {keyof typeof DOT} */ (status)] || 'bg-ink-faint')} aria-hidden />
        )}
        {label}
        <span className="sr-only">: {statusWord}</span>
      </span>
      <span className={cn('block text-xs', status === 'critical' ? 'text-block' : 'text-ink-slate')}>
        {detail || statusWord}
      </span>
      {plane ? (
        <span data-plane className="block text-[0.7rem] text-ink-faint">
          {t(`console.health.plane.${plane}`)}
        </span>
      ) : null}
    </>
  )
  return (
    <li
      data-status={status}
      className={cn('min-w-0 rounded-md px-3 py-2', grey ? 'border border-dashed border-not-measured-stroke' : 'border border-transparent')}
    >
      {href ? (
        <Link to={href} className={cn('block rounded-sm hover:underline', FOCUS_RING)}>
          {inner}
        </Link>
      ) : (
        inner
      )}
    </li>
  )
}
