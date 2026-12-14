import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { buildAttentionItems } from '../lib/attentionItems.js'
import { needsYouAllClear, needsYouFailedSourceIds } from '../lib/needsYouSources.js'
import { Chip } from '@/components/ksar/Chip.jsx'
import { State } from '@/components/ksar/State.jsx'
import { OVERVIEW_ACTION_LINK_CLASS } from './actionLinkClass.js'

/**
 * @param {{
 *   loading?: boolean,
 *   inbox?: { counts?: Record<string, number> } | null,
 *   certDaysLeft?: number | null,
 *   appealsPending?: number | null,
 *   licenseSeats?: { active?: number, max?: number } | null,
 *   firstDay?: boolean,
 *   sourceStates?: Record<string, 'ok' | 'error' | 'pending' | 'skipped'>,
 *   onRefresh?: () => void,
 * }} props
 */
export function NeedsYouPanel({
  loading,
  inbox,
  certDaysLeft,
  appealsPending,
  licenseSeats,
  firstDay,
  sourceStates = {},
  onRefresh,
}) {
  const { t } = useTranslation('overview')
  const auth = useAuth()
  const canContinueSetup = canPerform(auth, 'overview.continueSetup')
  const items = buildAttentionItems({
    inbox,
    certDaysLeft,
    appealsPending,
    licenseSeats,
    t,
  })

  const failedIds = needsYouFailedSourceIds(sourceStates)
  const failedNames = failedIds.map((id) => t(`needsYou.source.${id}`)).join(', ')
  const allClear = needsYouAllClear(sourceStates, items)

  if (loading) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-4" aria-busy="true">
        <State kind="skeleton" />
      </section>
    )
  }

  if (firstDay) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-5">
        <h2 className="text-base font-semibold text-ink">{t('needsYou.firstDayTitle')}</h2>
        <p className="mt-2 max-w-xl text-sm text-ink-slate">{t('needsYou.firstDayDetail')}</p>
        {canContinueSetup ? (
          <Link to="/setup" className={`mt-4 ${OVERVIEW_ACTION_LINK_CLASS}`}>
            {t('needsYou.firstDayAction')}
          </Link>
        ) : null}
      </section>
    )
  }

  if (allClear) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-5">
        <h2 className="text-base font-semibold text-ink">{t('needsYou.title')}</h2>
        <p className="mt-2 text-sm text-ink-slate">{t('needsYou.allClear')}</p>
      </section>
    )
  }

  return (
    <section className="rounded-lg border border-seam bg-panel" aria-labelledby="needs-you-heading">
      <div className="flex items-center gap-2 border-b border-seam px-4 py-3">
        <h2 id="needs-you-heading" className="text-base font-semibold text-ink">
          {t('needsYou.title')}
        </h2>
        {items.length ? <Chip tone="accent">{items.length}</Chip> : null}
      </div>
      {failedNames ? (
        <p className="border-b border-seam px-4 py-3 text-sm text-ink-slate">
          {t('needsYou.checkFailed', { sources: failedNames })}
          {onRefresh ? (
            <>
              {' '}
              <button type="button" className="font-medium text-petrol underline" onClick={onRefresh}>
                {t('page.refresh')}
              </button>
            </>
          ) : null}
        </p>
      ) : null}
      {items.length ? (
        <ul className="divide-y divide-seam">
          {items.map((item) => (
            <li key={item.id} className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <p className="text-sm font-semibold text-ink">{item.title}</p>
                <p className="mt-0.5 text-sm text-ink-slate">{item.detail}</p>
              </div>
              <Link to={item.to} className={OVERVIEW_ACTION_LINK_CLASS}>
                {item.action}
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-4 py-3 text-sm text-ink-slate">{t('needsYou.partialEmpty')}</p>
      )}
    </section>
  )
}
