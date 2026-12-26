import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { AUDIT_VERIFY_PATH, auditVerifyOk, mapAuditVerifyFailure } from '@/features/audit/auditVerify.js'
import { REPORTS_PATHS } from '@/features/reports/lib/redirects.js'

export default function AuditEvidencePage() {
  const { t } = useTranslation('reports')
  const { isAdmin } = useAuth()
  const toast = useToast()

  const statusQ = useQuery({
    queryKey: ['admin', 'audit-bundle', 'status'],
    queryFn: async () => (await api.get('/api/v1/audit/bundle/status')).data,
  })
  const enabled = Boolean(statusQ.data?.ff_audit_bundle_enabled || statusQ.data?.configured)
  // P-n: never paint the raw feature-flag name from the API honesty string when evidence is off.
  const offHonesty = t('auditEvidence.offBody')
  // A10: the console's own words (check value, not a signature), never the API's English text.
  const pageHonesty = enabled
    ? `${t('auditEvidence.checkValue')} ${t('auditEvidence.honesty')}`
    : statusQ.isSuccess
      ? offHonesty
      : t('auditEvidence.honesty')

  const previewQ = useQuery({
    queryKey: ['admin', 'audit-bundle', 'preview'],
    queryFn: async () => (await api.get('/api/v1/audit/bundle/preview')).data,
    enabled,
  })

  const verifyQ = useQuery({
    queryKey: ['admin', 'audit', 'verify'],
    queryFn: async () => (await api.get(AUDIT_VERIFY_PATH)).data,
    enabled,
    retry: false,
  })

  const create = useMutation({
    mutationFn: async () => (await api.post('/api/v1/audit/bundle', {})).data,
    onSuccess: (data) => {
      toast(t('auditEvidence.createOk'))
      if (data?.download_url) {
        window.open(data.download_url, '_blank', 'noopener,noreferrer')
      }
    },
  })

  const preview = previewQ.data?.preview
  const summary = preview?.summary || {}
  const visits = preview?.visits || summary.visits_table || {}
  const counts = preview?.counts || summary.case_counts || {}
  const policySizes = preview?.policy_sizes || {}

  // W6-R: same status-aware rule as Admin Changes (an unsigned or key_missing trail is never "Intact").
  const verifyOk = auditVerifyOk(verifyQ.data)
  const verifyIssues = verifyQ.isError
    ? mapAuditVerifyFailure(verifyQ.error).issues
    : verifyQ.data?.issues || []
  // Verify sends its plain messages as { reason: 'message', text }; show those, not blank bullets.
  const verifyLines = verifyIssues.map((issue) => issue?.message || issue?.text).filter(Boolean)

  return (
    <StandardPage
      title={t('auditEvidence.title')}
      subtitle={t('auditEvidence.subtitle')}
      honesty={pageHonesty}
      notice={
        <Notice tone="info" title={t('auditEvidence.reportsLinkTitle')}>
          {t('auditEvidence.reportsLinkBody')}{' '}
          <Link className="text-petrol underline" to={REPORTS_PATHS.catalog}>
            {t('auditEvidence.reportsLink')}
          </Link>
        </Notice>
      }
    >
      {statusQ.isPending ? <State kind="skeleton" title={t('auditEvidence.loading')} /> : null}
      {statusQ.isError ? (
        <State kind="error" title={t('auditEvidence.statusError')}>
          {formatApiError(statusQ.error)}
        </State>
      ) : null}

      {!enabled && statusQ.isSuccess ? (
        <State kind="empty" title={t('auditEvidence.offTitle')}>
          {offHonesty}
        </State>
      ) : null}

      {enabled ? (
        <div className="flex flex-col gap-4">
          <article className="rounded-lg border border-seam bg-panel p-4">
            <h2 className="text-base font-semibold text-ink">{t('auditEvidence.previewTitle')}</h2>
            <p className="mt-1 text-sm text-ink-slate">{t('auditEvidence.previewHint')}</p>
            {previewQ.isPending ? <State kind="skeleton" title={t('auditEvidence.previewLoading')} /> : null}
            {previewQ.isError ? (
              <State kind="error" title={t('auditEvidence.previewError')}>
                {formatApiError(previewQ.error)}
              </State>
            ) : null}
            {preview ? (
              <dl className="mt-4 grid gap-3 sm:grid-cols-2" data-testid="audit-bundle-summary">
                <div>
                  <dt className="text-xs text-ink-slate">{t('auditEvidence.visits')}</dt>
                  <dd className="font-mono text-xs text-ink">
                    {t('auditEvidence.visitsCounts', {
                      total: (summary.visits_table || visits).total ?? '—',
                      allow: (summary.visits_table || visits).allow ?? '—',
                      block: (summary.visits_table || visits).block ?? '—',
                      rbi: (summary.visits_table || visits).rbi ?? '—',
                    })}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-ink-slate">{t('auditEvidence.cases')}</dt>
                  <dd className="font-mono text-xs text-ink">
                    {t('auditEvidence.caseCounts', {
                      investigation: (summary.case_counts || counts).investigation_cases ?? '—',
                      open: (summary.case_counts || counts).investigation_cases_open ?? '—',
                      dlpEvents: (summary.case_counts || counts).dlp_events ?? '—',
                      dlpCases: (summary.case_counts || counts).dlp_cases ?? '—',
                    })}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-ink-slate">{t('auditEvidence.policyDiffs')}</dt>
                  <dd className="font-mono text-xs text-ink">
                    {t('auditEvidence.policyDiffCounts', {
                      diffs: summary.policy_diffs_count ?? (preview.policy_diffs || []).length,
                      backups: summary.policy_backups_count ?? (preview.policy_backups || []).length,
                    })}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-ink-slate">{t('auditEvidence.backupTest')}</dt>
                  <dd className="font-mono text-xs text-ink">
                    {summary.backup_test_result ||
                      ((preview.policy_backups || []).length ? 'ok' : t('auditEvidence.notConfigured'))}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-xs text-ink-slate">{t('auditEvidence.policySizes')}</dt>
                  <dd className="font-mono text-xs text-ink">
                    {t('auditEvidence.policySizeList', {
                      whitelist: policySizes.whitelist ?? '—',
                      blocklist: policySizes.blocklist ?? '—',
                      overrides: policySizes.overrides ?? '—',
                      wildcards: policySizes.active_wildcards ?? '—',
                    })}
                  </dd>
                </div>
              </dl>
            ) : null}
          </article>

          <article className="rounded-lg border border-seam bg-panel p-4">
            <h2 className="text-base font-semibold text-ink">{t('auditEvidence.chainTitle')}</h2>
            <p className="mt-1 text-sm text-ink-slate">{t('auditEvidence.chainHint')}</p>
            {verifyQ.isPending ? <State kind="skeleton" title={t('auditEvidence.chainLoading')} /> : null}
            {verifyQ.isError && verifyIssues.length === 0 ? (
              <State kind="error" title={t('auditEvidence.chainError')}>
                {formatApiError(verifyQ.error)}
              </State>
            ) : null}
            {verifyQ.isSuccess || verifyIssues.length ? (
              <p className="mt-3 text-sm text-ink">
                {verifyOk ? (
                  <span>
                    {t('auditEvidence.chainIntact', { count: verifyQ.data?.entry_count ?? '—' })}
                  </span>
                ) : (
                  <span className="text-block">{t('auditEvidence.chainBroken')}</span>
                )}
              </p>
            ) : null}
            {verifyLines.length ? (
              <ul className="mt-2 list-inside list-disc text-xs text-ink-slate">
                {verifyLines.map((line, i) => (
                  <li key={i}>{line}</li>
                ))}
              </ul>
            ) : null}
          </article>

          {isAdmin ? (
            <div className="flex flex-wrap items-center gap-3">
              <Button type="button" disabled={create.isPending} onClick={() => create.mutate()}>
                {create.isPending ? t('auditEvidence.creating') : t('auditEvidence.create')}
              </Button>
              {create.isError ? (
                <span className="text-sm text-block">{formatApiError(create.error)}</span>
              ) : null}
            </div>
          ) : (
            <Notice tone="info" title={t('auditEvidence.viewOnlyTitle')}>
              {t('auditEvidence.viewOnlyBody')}
            </Notice>
          )}
        </div>
      ) : null}
    </StandardPage>
  )
}
