import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import CertificatesPanels from './CertificatesPanels.jsx'
import { useCertificateMutations, useCertificatesStatus, useTrustSummary } from './useCertificatesApi.js'
import { certExpiryTone } from '../lib/certExpiry.js'

export default function CertificatesPage() {
  const { t } = useTranslation()
  const toast = useToast()
  const statusQ = useCertificatesStatus()
  const trustQ = useTrustSummary()
  const mut = useCertificateMutations()
  const leaf = statusQ.data?.leaf || {}
  const leafDays = leaf.days_left
  const expiryTone = certExpiryTone(leafDays, {
    lifetimeDays: leaf.lifetime_days,
    autoRenewed: leaf.auto_renewed !== false,
  })
  const warnings = statusQ.data?.warnings || []

  const honesty =
    expiryTone === 'critical' || expiryTone === 'rotate'
      ? t('certificates.honestyUrgent', { days: leafDays ?? '—' })
      : expiryTone === 'warn'
        ? t('certificates.honestyWarnShort', { days: leafDays })
        : undefined

  return (
    <StandardPage title={t('certificates.title')} subtitle={t('certificates.subtitle')} honesty={honesty}>
      {warnings.length > 0 ? (
        <Notice tone="warning" title={t('certificates.expiryWarningTitle')}>
          {warnings.join(', ')}
        </Notice>
      ) : null}
      {(statusQ.isError || trustQ.isError) && (
        <State kind="error" title={t('certificates.loadError')}>
          {formatApiError(statusQ.error || trustQ.error)}
        </State>
      )}
      <Notice tone="info" title={t('certificates.adminUiHttpsTitle')}>
        {t('certificates.adminUiHttpsNotAvailable')}
      </Notice>
      <CertificatesPanels
        statusQ={statusQ}
        trustQ={trustQ}
        rotateLeaf={mut.rotateLeaf}
        startCa={mut.startCa}
        confirmCa={mut.confirmCa}
        abortCa={mut.abortCa}
        onToast={(msg) => toast(msg)}
      />
    </StandardPage>
  )
}
