import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import OverviewPage from '../OverviewPage.jsx'
import { installOverviewDevMocks } from './installOverviewDevMocks.js'

/** Dev-only harness: mocked dashboard APIs, no live sidecar required. */
export default function OverviewPreview() {
  const { t } = useTranslation('overview')
  useEffect(() => {
    installOverviewDevMocks()
  }, [])

  return (
    <div className="p-4" data-testid="overview-preview">
      <p className="mb-6 text-sm text-ink-slate">{t('dev.previewNote')}</p>
      <OverviewPage />
    </div>
  )
}
