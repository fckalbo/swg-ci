import { CheckIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { SETUP_RAIL_STEPS } from '@/features/setup/lib/wizardSteps.js'
import { cn } from '@/lib/utils'

/**
 * @param {{
 *   activeStep: string | null,
 *   screen?: string,
 *   summaries: Record<string, string | undefined>,
 * }} props
 */
export function SetupStepRail({ activeStep, screen, summaries }) {
  const { t } = useTranslation('setup')
  const order = SETUP_RAIL_STEPS
  const activeIdx = activeStep ? order.indexOf(activeStep) : -1

  return (
    <div className="flex flex-col gap-6">
      <p className="text-ink-slate text-xs">{t('rail.eta')}</p>
      <ol className="flex flex-col gap-1">
        {order.map((stepId, index) => {
          const done = screen === 'done' || (activeIdx > index)
          const active = activeStep === stepId && screen !== 'done'
          return (
            <li
              key={stepId}
              className={cn(
                'rounded-lg px-3 py-2.5',
                active && 'bg-petrol-wash',
                !active && !done && 'text-ink-slate',
              )}
            >
              <div className="flex items-start gap-2.5">
                <span
                  className={cn(
                    'mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold',
                    done ? 'bg-allow-fill text-[var(--on-fill)]' : active ? 'bg-petrol-fill text-[var(--on-fill)]' : 'border border-seam-strong bg-panel text-ink-slate',
                  )}
                  aria-hidden
                >
                  {done ? <CheckIcon className="size-3.5" /> : index + 1}
                </span>
                <span className="min-w-0">
                  <span className="block text-sm font-semibold text-ink">{t(`rail.${stepId}.title`)}</span>
                  <span className="text-ink-slate mt-0.5 block text-xs">
                    {summaries[stepId] || t(`rail.${stepId}.hint`)}
                  </span>
                </span>
              </div>
            </li>
          )
        })}
      </ol>
      <div className="border border-seam rounded-lg bg-panel px-3 py-3 text-xs text-ink-slate">{t('rail.progressNote')}</div>
    </div>
  )
}
