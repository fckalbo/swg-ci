import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import OpenProblemsPanel from './OpenProblemsPanel.jsx'
import HowOftenPanel from './HowOftenPanel.jsx'
import WhereTheyGoPanel from './WhereTheyGoPanel.jsx'

const TAB_IDS = ['open', 'how-often', 'where']

/** Y12–Y14 Alerts */
export default function AlertsPage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const tab = TAB_IDS.includes(params.get('tab') || '') ? params.get('tab') : 'open'

  const tabs = useMemo(() => TAB_IDS.map((id) => ({ id, label: t(`alerts.tabs.${id}`) })), [t])

  return (
    <StandardPage
      title={t('alerts.title')}
      subtitle={t('alerts.subtitle')}
      honesty={t('alerts.honesty')}
      tabs={tabs}
      tab={tab}
      onTab={(id) => setParams(id === 'open' ? {} : { tab: id }, { replace: true })}
    >
      {tab === 'open' ? <OpenProblemsPanel embedded /> : null}
      {tab === 'how-often' ? <HowOftenPanel embedded /> : null}
      {tab === 'where' ? <WhereTheyGoPanel /> : null}
    </StandardPage>
  )
}
