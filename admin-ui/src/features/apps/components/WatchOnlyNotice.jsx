import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/ksar/Notice.jsx'

/** A2 — team choices logged, not blocked until enforcement is on. */
export function WatchOnlyNotice() {
  const { t } = useTranslation('apps')
  return (
    <Notice tone="warning" title={t('cloud.watchOnlyTitle')}>
      {t('cloud.watchOnlyBody')}{' '}
      <Link to="/apps/cloud-rules" className="font-medium text-petrol underline-offset-2 hover:underline">
        {t('cloud.rulesLink')}
      </Link>
    </Notice>
  )
}
