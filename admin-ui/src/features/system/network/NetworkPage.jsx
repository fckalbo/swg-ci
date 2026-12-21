import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import NetworkOverviewPanel from './NetworkOverviewPanel.jsx'
import ClientGatewayPanel from './ClientGatewayPanel.jsx'
import DnsResolversFeature from '@/features/network/DnsResolvers.jsx'
import InternetCheckPanel from '@/features/network/InternetCheckPanel.jsx'

const TABS = ['overview', 'client', 'name-servers']

export default function NetworkPage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const raw = params.get('tab')
  const tab = TABS.includes(raw || '') ? raw : 'overview'

  const tabs = useMemo(
    () => [
      { id: 'overview', label: t('network.tabs.overview') },
      { id: 'client', label: t('network.tabs.client') },
      { id: 'name-servers', label: t('network.tabs.nameServers') },
    ],
    [t],
  )

  return (
    <StandardPage
      title={t('network.title')}
      subtitle={t('network.subtitle')}
      honesty={t('network.honesty')}
      tabs={tabs}
      tab={tab}
      onTab={(id) => setParams(id === 'overview' ? {} : { tab: id }, { replace: true })}
    >
      {tab === 'overview' ? (
        <>
          <NetworkOverviewPanel />
          <InternetCheckPanel />
        </>
      ) : null}
      {tab === 'client' ? <ClientGatewayPanel /> : null}
      {tab === 'name-servers' ? <DnsResolversFeature embedded /> : null}
    </StandardPage>
  )
}
