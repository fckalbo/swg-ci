import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { NotAllowed } from '@/components/ksar/NotAllowed.jsx'
import { getAdminUiScheme } from '@/shared/lib/adminApi.js'
import RemoteAccessPanel from './RemoteAccessPanel.jsx'

/** Y17 Remote access — management plane SSH only */
export default function RemoteAccessPage() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  // Same query as the panel (shared cache): R1 appliances have different controls.
  const schemeQ = useQuery({
    queryKey: ['admin', 'preferences', 'admin-ui'],
    queryFn: getAdminUiScheme,
    enabled: isAdmin,
  })
  const r1 = schemeQ.data?.profile === 'r1'
  if (!isAdmin) {
    return (
      <StandardPage title={t('settingsRemote.title')} subtitle={t('settingsRemote.subtitle')}>
        <NotAllowed>
          <p>{t('settingsRemote.notAllowed')}</p>
          <p className="mt-3 text-sm">
            <Link to="/settings/appearance" className="text-petrol underline">
              {t('settingsRemote.appearanceLink')}
            </Link>
          </p>
        </NotAllowed>
      </StandardPage>
    )
  }
  return (
    <StandardPage
      title={t('settingsRemote.title')}
      subtitle={t(r1 ? 'settingsRemote.r1.subtitle' : 'settingsRemote.subtitle')}
      honesty={t(r1 ? 'settingsRemote.r1.honesty' : 'settingsRemote.honesty')}
    >
      <RemoteAccessPanel />
    </StandardPage>
  )
}
