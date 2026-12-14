import { useTranslation } from 'react-i18next'
import CloudAppsPage from '@/features/apps/cloud/CloudAppsPage.jsx'

/** Dev harness — uses live API when the sidecar is reachable. */
export default function AppsPreview() {
  const { t } = useTranslation('apps')
  return (
    <div className="flex flex-col gap-12 p-4" data-testid="apps-preview">
      <p className="text-sm text-ink-slate">{t('dev.previewNote')}</p>
      <section aria-label={t('cloud.title')}>
        <CloudAppsPage />
      </section>
    </div>
  )
}
