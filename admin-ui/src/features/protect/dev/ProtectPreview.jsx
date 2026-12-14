import { useTranslation } from 'react-i18next'
import RulesPage from '@/features/protect/rules/RulesPage.jsx'
import TestSitePage from '@/features/protect/test-site/TestSitePage.jsx'
import AccessRequestsPage from '@/features/protect/access-requests/AccessRequestsPage.jsx'
import FileScanningPage from '@/features/protect/standard/FileScanningPage.jsx'
import DnsBlockingPage from '@/features/protect/standard/DnsBlockingPage.jsx'
import PhishingPage from '@/features/protect/standard/PhishingPage.jsx'
import ReadableRulesPage from '@/features/protect/standard/ReadableRulesPage.jsx'

/** Dev-only layout harness (DEV-guarded route in App.jsx; APIs hit the real sidecar or Vite proxy). */
export default function ProtectPreview() {
  const { t } = useTranslation('protect')
  return (
    <div className="flex flex-col gap-10 p-4" data-testid="protect-preview">
      <p className="text-sm text-ink-slate">{t('dev.previewNote')}</p>
      <section aria-label={t('rules.title')}>
        <RulesPage />
      </section>
      <section aria-label={t('testSite.title')}>
        <TestSitePage />
      </section>
      <section aria-label={t('access.title')}>
        <AccessRequestsPage />
      </section>
      <section aria-label={t('fileScan.title')}>
        <FileScanningPage />
      </section>
      <section aria-label={t('dnsBlocking.title')}>
        <DnsBlockingPage />
      </section>
      <section aria-label={t('phishing.title')}>
        <PhishingPage />
      </section>
      <section aria-label={t('readableRules.title')}>
        <ReadableRulesPage />
      </section>
    </div>
  )
}
