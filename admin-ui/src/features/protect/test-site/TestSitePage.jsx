import { useMutation } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { canPerform } from '@/app/capabilities.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { gateStepsFromCanary, plainVerdictLabel } from '@/features/protect/lib/gateSteps.js'
import { normalizeTestUrl } from '@/features/classifier/testUrlCanary.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

const TEST_PATH = '/admin/classify/test'

export default function TestSitePage() {
  const { t } = useTranslation('protect')
  const auth = useAuth()
  const { isAuthenticated, canPolicyEdit } = auth
  const canTest = canPerform(auth, 'protect.testSite')
  const [searchParams] = useSearchParams()
  const [urlInput, setUrlInput] = useState(searchParams.get('url') || '')
  const [result, setResult] = useState(null)

  useEffect(() => {
    const url = searchParams.get('url')
    if (url) setUrlInput(url)
  }, [searchParams])

  const testMut = useMutation({
    mutationFn: async () => {
      const displayUrl = normalizeTestUrl(urlInput)
      if (!displayUrl) throw new Error('empty')
      if (!isAuthenticated || !canTest) throw new Error('auth')
      const { data } = await api.post(TEST_PATH, { url: displayUrl })
      return { ...data, probed_url: displayUrl }
    },
    onSuccess: (data) => setResult(data),
    onError: () => setResult(null),
  })

  const steps = result ? gateStepsFromCanary(result, t) : null
  const verdict = String(result?.verdict || '').toLowerCase()
  const timeout = Boolean(result?.triton_timeout)
  const decidedBy = String(result?.decided_by || '')

  if (!canTest) {
    return (
      <div className="flex flex-col gap-5">
        <PageHead title={t('testSite.title')} subtitle={t('testSite.subtitle')} />
        <Notice tone="warning" title={t('testSite.roleDeniedTitle', 'Your role cannot test a site')}>
          {t('testSite.roleDeniedBody', 'Ask a policy editor or admin to run Test a site.')}
        </Notice>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-5">
      <PageHead title={t('testSite.title')} subtitle={t('testSite.subtitle')} />
      <form
        className="flex flex-col gap-3 rounded-lg border border-seam bg-panel p-4"
        onSubmit={(e) => {
          e.preventDefault()
          testMut.mutate()
        }}
      >
        <Field
          id="test-site-url"
          label={t('testSite.urlLabel')}
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          placeholder={t('testSite.urlPlaceholder')}
          mono
        />
        <Button type="submit" variant="primary" disabled={testMut.isPending || !urlInput.trim()}>
          {testMut.isPending ? t('testSite.testing') : result ? t('testSite.testAgain', 'Test the site again') : t('testSite.test')}
        </Button>
      </form>

      {testMut.isError ? (
        <State kind="error" title={t('testSite.errorTitle')}>
          {formatApiError(testMut.error)}
        </State>
      ) : null}

      {testMut.isPending ? <State kind="skeleton" title={t('testSite.running')} /> : null}

      {result ? (
        <div className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-ink">
              {decidedBy === 'would_be_checked_by_ai' || verdict === 'would_be_checked_by_ai'
                ? t('testSite.decidedBy.would_be_checked_by_ai')
                : `${plainVerdictLabel(verdict, t)}${decidedBy ? ` · ${t(`testSite.decidedBy.${decidedBy}`, decidedBy.replace(/_/g, ' '))}` : ''}`}
            </span>
            {decidedBy === 'would_be_checked_by_ai' || verdict === 'would_be_checked_by_ai' ? (
              <Chip tone="neutral">{t('testSite.decidedBy.would_be_checked_by_ai')}</Chip>
            ) : null}
            {verdict === 'allow' ? <Chip tone="allow">{t('verdict.allow')}</Chip> : null}
            {verdict.startsWith('block') ? <Chip tone="block">{t('verdict.block')}</Chip> : null}
            {verdict === 'rbi' ? <Chip tone="safe">{t('verdict.openSafely')}</Chip> : null}
          </div>
          {timeout ? (
            <Notice tone="warning" title={t('testSite.timeoutTitle')}>
              {t('testSite.timeoutBody')}
            </Notice>
          ) : null}
          {steps ? <GatePassage label={t('testSite.gates')} steps={steps} /> : null}
          {canPolicyEdit ? (
            <div className="flex flex-wrap gap-2">
              <Link
                to="/rules"
                state={{ addDomain: result.probed_url || urlInput }}
                className="inline-flex min-h-9 items-center rounded-md border border-seam-strong bg-panel px-3.5 text-sm font-medium text-ink hover:bg-panel-sunk"
              >
                {t('testSite.makeRule')}
              </Link>
              <Button variant="ghost" disabled title={t('testSite.caseDisabled')}>
                {t('testSite.startCase')}
              </Button>
            </div>
          ) : null}
          <p className="text-xs text-ink-slate">{t('testSite.caseHonesty')}</p>
        </div>
      ) : (
        <State kind="empty" title={t('testSite.beforeTitle')}>
          {t('testSite.beforeBody')}
        </State>
      )}
    </div>
  )
}
