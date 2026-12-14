import { useTranslation } from 'react-i18next'
import LoginFeature from '@/features/auth/Login.jsx'
import ConnectionStatusAside from '@/features/people/directory/ConnectionStatusAside.jsx'
import ConnectionPanel from '@/features/people/directory/ConnectionPanel.jsx'
import GroupsPage from '@/features/people/groups/GroupsPage.jsx'
import { PeopleDevQuery } from './PeopleDevQuery.jsx'

/**
 * DEV-only People harness with seeded API cache (see App.jsx `/dev/people`).
 * Use theme toggle + ar-SA locale for dark/RTL screenshots.
 */
export default function PeoplePreview() {
  const { t } = useTranslation('people')
  return (
    <PeopleDevQuery>
      <div className="flex flex-col gap-12 bg-ground p-4 text-ink" data-testid="people-preview">
        <p className="text-sm text-ink-slate">{t('dev.previewNote')}</p>
        <section aria-label={t('signIn.heroTitle')}>
          <LoginFeature />
        </section>
        <section aria-label={t('identity.connection.statusPanelTitle')} className="max-w-4xl">
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(16rem,22rem)]">
            <ConnectionPanel />
            <ConnectionStatusAside />
          </div>
        </section>
        <section aria-label={t('access.groups.title')}>
          <GroupsPage />
        </section>
      </div>
    </PeopleDevQuery>
  )
}
