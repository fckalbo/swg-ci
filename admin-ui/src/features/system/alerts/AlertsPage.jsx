import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import AlertItemPage from '@/features/alerts/bell/AlertItemPage.jsx'
import { useConsoleW8 } from '@/app/consoleW8.js'
import OpenProblemsPanel from './OpenProblemsPanel.jsx'
import HowOftenPanel from './HowOftenPanel.jsx'
import WhereTheyGoPanel from './WhereTheyGoPanel.jsx'

const TAB_IDS = ['open', 'how-often', 'where']
/** Tab → shellSurfaceAccess key; Open problems follows the page (console, server-scoped). */
const TAB_SURFACE = { open: 'alerts', 'how-often': 'alertsHowOften', where: 'alertsWhere' }

/** Y12–Y14 Alerts */
export default function AlertsPage() {
  const { t } = useTranslation()
  const auth = useAuth()
  const [params, setParams] = useSearchParams()
  const shell = shellSurfaceAccess(auth)
  // Offer only the tabs whose read the server admits for this role (How often / Where are auditor).
  const offeredKey = TAB_IDS.filter((id) => shell[TAB_SURFACE[id]]).join(',')
  const offered = offeredKey.split(',')
  const tab = offered.includes(params.get('tab') || '') ? params.get('tab') : 'open'
  // /alerts?item=<id>: that alert in full (the W8 bell and dashboard link here). Its read
  // (GET /admin/notifications/inbox/{id}) exists only with the W8 console on; off, the list shows.
  const { on: consoleW8 } = useConsoleW8()
  const itemId = consoleW8 ? params.get('item') || '' : ''

  const tabs = useMemo(
    () => offeredKey.split(',').map((id) => ({ id, label: t(`alerts.tabs.${id}`) })),
    [t, offeredKey],
  )

  return (
    <StandardPage
      title={t('alerts.title')}
      subtitle={t('alerts.subtitle')}
      honesty={t('alerts.honesty')}
      tabs={tabs}
      tab={tab}
      onTab={(id) => setParams(id === 'open' ? {} : { tab: id }, { replace: true })}
    >
      {tab === 'open' && itemId ? <AlertItemPage itemId={itemId} onBack={() => setParams({})} /> : null}
      {tab === 'open' && !itemId ? <OpenProblemsPanel embedded /> : null}
      {tab === 'how-often' ? <HowOftenPanel embedded /> : null}
      {tab === 'where' ? <WhereTheyGoPanel /> : null}
    </StandardPage>
  )
}
