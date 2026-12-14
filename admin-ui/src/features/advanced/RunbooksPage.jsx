import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

function stepText(step, t) {
  if (typeof step === 'string') return step
  if (step && typeof step === 'object') {
    if (step.verb) return step.detail ? `${step.verb} — ${step.detail}` : String(step.verb)
    if (step.action) return String(step.action)
  }
  return t('runbooks.stepFallback')
}

export default function RunbooksPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin, canAuditRead } = useAuth()
  const allowed = isAdmin || canAuditRead

  const q = useQuery({
    queryKey: ['admin', 'runbooks', 'catalog'],
    queryFn: async () => (await api.get('/api/v1/admin/runbooks')).data,
    enabled: allowed,
  })

  if (!allowed) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAudit"
        titleKey="notAllowed.auditTitle"
        bodyKey="notAllowed.auditBody"
        pageTitleKey="runbooks.title"
        pageSubtitleKey="runbooks.subtitle"
        honesty="runbooks.honesty"
      />
    )
  }

  const runbooks = q.data?.runbooks || []
  const configured = Boolean(q.data?.configured)

  return (
    <AdvancedStandardPage title={t('runbooks.title')} subtitle={t('runbooks.subtitle')} honesty={t('runbooks.honesty')}>
      {q.isPending ? (
        <State kind="skeleton" />
      ) : q.isError ? (
        <State kind="error" title={t('common.loadError')} onAction={() => void q.refetch()} actionLabel={t('common.refresh')}>
          {formatApiError(q.error)}
        </State>
      ) : (
        <section className="rounded-lg border border-seam bg-panel">
          <header className="flex items-center justify-between gap-2 border-b border-seam px-4 py-3">
            <div>
              <h2 className="text-sm font-semibold text-ink">{t('runbooks.catalogTitle')}</h2>
              <p className="text-xs text-ink-slate">{t('runbooks.catalogHint')}</p>
            </div>
            <Chip tone={configured ? 'allow' : 'neutral'}>
              {configured ? t('runbooks.configured') : t('runbooks.notConfigured')}
            </Chip>
          </header>
          {runbooks.length === 0 ? (
            <State kind="empty" title={t('runbooks.empty')} />
          ) : (
            <ul className="divide-y divide-seam">
              {runbooks.map((rb) => {
                const steps = Array.isArray(rb.steps) ? rb.steps : []
                return (
                  <li key={rb.name} className="px-4 py-3 text-sm" data-testid={`runbook-${rb.name}`}>
                    <div className="font-medium text-ink">{rb.title || rb.name}</div>
                    <div className="font-mono text-xs text-ink-slate">{rb.name}</div>
                    {rb.description ? <p className="mt-1 text-xs text-ink-slate">{rb.description}</p> : null}
                    <ol className="mt-2 list-inside list-decimal text-xs text-ink-slate">
                      {steps.map((step, i) => (
                        <li key={`${rb.name}-${i}`}>{stepText(step, t)}</li>
                      ))}
                    </ol>
                  </li>
                )
              })}
            </ul>
          )}
        </section>
      )}
    </AdvancedStandardPage>
  )
}
