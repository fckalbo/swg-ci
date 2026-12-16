import { useEffect, useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { postDirectoryLdapSync } from '@/shared/lib/adminApi.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import ConnectionPanel from './ConnectionPanel.jsx'
import ConnectionStatusAside from './ConnectionStatusAside.jsx'
import WindowsLoginPanel from './WindowsLoginPanel.jsx'
import ImportPanel from './ImportPanel.jsx'
import PeoplePanel from './PeoplePanel.jsx'
import ComputersPanel from './ComputersPanel.jsx'
import {
  defaultDirectoryTab,
  directoryTabAllowed,
  normalizeDirectoryTab,
} from '../lib/directoryTabs.js'

export default function DirectoryPage() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const { hydrated, isAdmin, canAuditRead, canPolicyEdit } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()

  const showUsers = canAuditRead || canPolicyEdit
  const showConfig = isAdmin
  const fallbackTab = useMemo(() => defaultDirectoryTab({ showConfig, showUsers }), [showConfig, showUsers])

  const tabParam = searchParams.get('tab')
  const normalized = normalizeDirectoryTab(tabParam)
  const activeTab = useMemo(() => {
    const candidate = normalized || fallbackTab
    if (directoryTabAllowed(candidate, { showConfig, showUsers })) return candidate
    return fallbackTab
  }, [normalized, fallbackTab, showConfig, showUsers])

  const syncMut = useMutation({
    mutationFn: () => postDirectoryLdapSync(),
    onSuccess: () => {
      toast(t('identity.ldap.syncTriggered'))
      void qc.invalidateQueries({ queryKey: ['admin', 'directory'] })
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'ldap'] })
    },
  })

  useEffect(() => {
    if (!hydrated) return
    const canonical = normalizeDirectoryTab(tabParam)
    if (tabParam && tabParam !== canonical && canonical) {
      setSearchParams({ tab: canonical }, { replace: true })
      return
    }
    if (canonical && !directoryTabAllowed(canonical, { showConfig, showUsers })) {
      setSearchParams({ tab: fallbackTab }, { replace: true })
    }
  }, [hydrated, tabParam, showConfig, showUsers, fallbackTab, setSearchParams])

  if (!hydrated) {
    return <State kind="skeleton" title={t('directory.loadingSession')} />
  }

  const tabs = [
    ...(showConfig
      ? [
          { id: 'connection', label: t('identity.tabConnection') },
          { id: 'import', label: t('identity.import.tab') },
        ]
      : []),
    ...(showUsers
      ? [
          { id: 'people', label: t('identity.tabPeople') },
          { id: 'computers', label: t('identity.tabComputers') },
        ]
      : []),
  ]

  const headActions =
    showConfig && activeTab === 'connection' ? (
      <Button type="button" variant="secondary" disabled={syncMut.isPending} onClick={() => syncMut.mutate()}>
        {syncMut.isPending ? t('identity.import.syncing') : t('identity.import.syncNow')}
      </Button>
    ) : null

  return (
    <StandardPage
      title={t('identity.title')}
      subtitle={t('identity.subtitle')}
      honesty={t('identity.honestyScope')}
      notice={<Notice tone="info" title={t('identity.teamRulesNotEnforced')} />}
      tabs={tabs}
      tab={activeTab}
      onTab={(id) => setSearchParams({ tab: id }, { replace: true })}
      actions={headActions}
    >
      {activeTab === 'connection' ? (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(16rem,22rem)]">
          <div className="grid gap-6">
            <ConnectionPanel />
            <WindowsLoginPanel />
          </div>
          <ConnectionStatusAside />
        </div>
      ) : null}
      {activeTab === 'import' ? <ImportPanel /> : null}
      {activeTab === 'people' ? <PeoplePanel /> : null}
      {activeTab === 'computers' ? <ComputersPanel /> : null}
    </StandardPage>
  )
}
