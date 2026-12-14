import { useTranslation } from 'react-i18next'
import HealthPage from '../health/HealthPage.jsx'

/** DEV-only: preview System health with mocked queries via MSW-less skeleton (for screenshots). */
export default function SystemPreview() {
  const { t } = useTranslation()
  if (!import.meta.env.DEV) return null
  return (
    <div className="p-6">
      <p className="mb-4 text-sm text-ink-slate">{t('healthPage.title')} — dev preview</p>
      <HealthPage />
    </div>
  )
}
