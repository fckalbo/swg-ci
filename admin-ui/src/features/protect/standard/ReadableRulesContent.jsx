import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { buildReadablePreviewLines } from '@/features/protect/lib/readableRuleLines.js'
import { overrideRowsFromApi } from '@/features/protect/lib/overrideRows.js'
import { useBlocklistQuery, useOverridesQuery, useWhitelistQuery } from '@/features/protect/api/usePolicyQueries.js'
import { getRegoStatus } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const TENANT = 'global'

export default function ReadableRulesContent() {
  const { t } = useTranslation('protect')

  const statusQ = useQuery({
    queryKey: ['admin', 'rego', 'status'],
    queryFn: getRegoStatus,
  })

  // 50 is the smallest page the list API accepts (F-014); the preview shows 12 lines at most.
  const allowQ = useWhitelistQuery(TENANT, { page: 1, pageSize: 50, q: '' })
  const blockQ = useBlocklistQuery(TENANT, { page: 1, pageSize: 50, q: '' })
  const overridesQ = useOverridesQuery(TENANT)

  const listsLoading = allowQ.isPending || blockQ.isPending || overridesQ.isPending
  const listsError = allowQ.error || blockQ.error || overridesQ.error

  const forced = overrideRowsFromApi(overridesQ.data).map((row) => ({
    host: row.domain,
    verdict: row.verdict,
  }))

  const lines = buildReadablePreviewLines(
    {
      allow: allowQ.data?.domains ?? [],
      block: blockQ.data?.domains ?? [],
      forced,
    },
    t,
  )

  const totalRules =
    (allowQ.data?.total ?? 0) + (blockQ.data?.total ?? 0) + Object.keys(overridesQ.data?.overrides ?? {}).length

  const ffOpa = Boolean(statusQ.data?.ff_opa_enabled)

  return (
    <StandardPage
      title={t('readableRules.title')}
      subtitle={t('readableRules.subtitle')}
      actions={<Chip tone="neutral">{t('readableRules.previewBadge')}</Chip>}
      notice={
        <Notice tone="info" title={t('readableRules.previewTitle')}>
          {t('readableRules.previewBody')}
        </Notice>
      }
    >
      {statusQ.isError ? (
        <State
          kind="error"
          title={t('readableRules.statusError')}
          actionLabel={t('rules.retry')}
          onAction={() => void statusQ.refetch()}
        >
          {`${formatApiError(statusQ.error)} ${t('readableRules.statusErrorKeepsWorking')}`}
        </State>
      ) : null}

      <section
        className="rounded-lg border border-seam bg-panel"
        data-testid="readable-rules-page"
        aria-labelledby="readable-rules-heading"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-seam px-4 py-3">
          <h2 id="readable-rules-heading" className="text-base font-semibold text-ink">
            {t('readableRules.listTitle')}
          </h2>
          <span className="text-sm text-ink-slate">{t('readableRules.ruleCount', { count: totalRules })}</span>
        </div>

        {listsLoading ? (
          <State kind="skeleton" title={t('readableRules.listLoading')} />
        ) : listsError ? (
          <State kind="error" title={t('readableRules.listError')}>
            {formatApiError(listsError)}
          </State>
        ) : lines.length === 0 ? (
          <State kind="empty" title={t('readableRules.listEmpty')}>
            <Link to="/rules" className="text-petrol underline-offset-2 hover:underline">
              {t('readableRules.openRules')}
            </Link>
          </State>
        ) : (
          <>
            <ol className="divide-y divide-seam">
              {lines.map((line, i) => (
                <li key={`${i}-${line.slice(0, 24)}`} className="flex gap-3 px-4 py-3 text-sm text-ink">
                  <span className="w-8 shrink-0 font-mono text-xs text-ink-slate" aria-hidden>
                    {String(i + 1).padStart(2, '0')}
                  </span>
                  <span>{line}</span>
                </li>
              ))}
            </ol>
            {totalRules > lines.length ? (
              <p className="border-t border-seam px-4 py-2 text-xs text-ink-slate">
                {t('readableRules.previewTruncated', { count: totalRules })}
                {' · '}
                <Link to="/rules" className="text-petrol underline-offset-2 hover:underline">
                  {t('readableRules.openRules')}
                </Link>
              </p>
            ) : null}
          </>
        )}

        <div className="flex flex-wrap items-center gap-3 border-t border-seam px-4 py-3">
          <Button variant="primary" disabled title={t('readableRules.applyDisabledTitle')} data-testid="rego-apply-button">
            {t('readableRules.apply')}
          </Button>
          <span className="text-xs text-ink-slate">
            {ffOpa ? t('readableRules.applyGated') : t('readableRules.applyComing')}
          </span>
        </div>
      </section>
    </StandardPage>
  )
}
