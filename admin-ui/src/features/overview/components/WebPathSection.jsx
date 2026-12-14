import { useTranslation } from 'react-i18next'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { webPathStepsFromProbes, webPathSummaryTone } from '../lib/webPathSteps.js'

/**
 * @param {{
 *   loading?: boolean,
 *   error?: boolean,
 *   onRetry?: () => void,
 *   onDetail?: () => void,
 *   components?: { id?: string, status?: string }[],
 *   healthDetails?: Record<string, { healthy?: boolean }>,
 *   trust?: { trusted?: number, total?: number } | null,
 *   checksLatencyMs?: number | null,
 *   reducedDetail?: string,
 *   aiOn?: boolean,
 * }} props
 */
export function WebPathSection({
  loading,
  error,
  onRetry,
  onDetail,
  components,
  healthDetails,
  trust,
  checksLatencyMs,
  reducedDetail,
  aiOn = true,
}) {
  const { t } = useTranslation('overview')
  const steps = webPathStepsFromProbes({
    components,
    healthDetails,
    trust,
    checksLatencyMs,
    aiOn,
    t,
  })
  const tone = webPathSummaryTone(steps)

  return (
    <section className="rounded-lg border border-seam bg-panel p-4">
      <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-ink">{t('webPath.title')}</h2>
          <p className="mt-1 text-sm text-ink-slate">
            {tone === 'clear'
              ? t('webPath.summaryClear')
              : tone === 'reduced'
                ? reducedDetail || t('webPath.summaryReduced')
                : t('webPath.summaryAttention')}
          </p>
        </div>
        {onDetail ? (
          <Button type="button" variant="ghost" onClick={onDetail}>
            {t('webPath.detailAction')}
          </Button>
        ) : null}
      </div>

      {tone === 'reduced' ? (
        <div className="mb-4">
          <Notice tone="warning" title={t('webPath.reducedTitle')}>
            {t('webPath.reducedFailOpen')}
          </Notice>
        </div>
      ) : null}

      {loading ? <State kind="skeleton" /> : null}
      {error ? (
        <State kind="error" title={t('webPath.errorTitle')} actionLabel={t('webPath.retry')} onAction={onRetry}>
          {t('webPath.errorDetail')}
        </State>
      ) : null}
      {!loading && !error ? (
        <div className="overflow-x-auto pb-1">
          <GatePassage label={t('webPath.title')} steps={steps} />
        </div>
      ) : null}
    </section>
  )
}
