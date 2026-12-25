import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQueries } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { shellSurfaceAccess } from '@/app/shellSurfaceAccess.js'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { getLicenseStatus, getMailStatus, getNotificationInbox } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'

function HubRow({ to, title, hint, who, state }) {
  return (
    <Link
      to={to}
      className="flex flex-wrap items-center justify-between gap-3 border-b border-seam px-4 py-3 last:border-b-0 hover:bg-petrol-wash/40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-petrol"
    >
      <div className="min-w-0">
        <p className="font-medium text-ink">{title}</p>
        <p className="text-sm text-ink-slate">{hint}</p>
      </div>
      <div className="text-end text-sm text-ink-slate">
        <p>{who}</p>
        {state ? <MonoText className="text-xs">{state}</MonoText> : null}
      </div>
    </Link>
  )
}

/** Y10 Settings hub */
export default function SettingsHubPage() {
  const { t } = useTranslation()
  const auth = useAuth()
  const { isAdmin, isSuperadmin } = auth
  // Inbox is require_role("console") (notifications/routes.py:43); the Appearance row reads
  // GET /api/user/preferences, require_role("console") (user_prefs.py:92); admin rows stay admin.
  const canInbox = shellSurfaceAccess(auth).notificationBell
  const [mailQ, inboxQ, licenceQ, sshQ] = useQueries({
    queries: [
      { queryKey: ['mail', 'status'], queryFn: getMailStatus, enabled: isAdmin },
      {
        queryKey: ['notifications', 'inbox', 'open'],
        queryFn: () => getNotificationInbox('open,acknowledged'),
        enabled: canInbox,
      },
      { queryKey: ['license', 'status'], queryFn: getLicenseStatus, enabled: isAdmin },
      { queryKey: ['ssh', 'prefs'], queryFn: async () => (await api.get('/admin/preferences/ssh')).data, enabled: isAdmin },
    ],
  })

  const loading = [mailQ, inboxQ, licenceQ, sshQ].some((q) => q.isPending)

  return (
    <StandardPage title={t('settingsHub.title')} subtitle={t('settingsHub.subtitle')}>
      {loading ? <State kind="skeleton" /> : null}
      <section className="rounded-lg border border-seam bg-panel">
        <header className="border-b border-seam px-4 py-3">
          <h2 className="font-heading text-base font-semibold text-ink">{t('settingsHub.forYou')}</h2>
        </header>
        <HubRow
          to="/settings/appearance"
          title={t('settingsHub.appearanceTitle')}
          hint={t('settingsHub.appearanceHint')}
          who={t('settingsHub.whoEveryone')}
          state={t('settingsHub.currentAccount')}
        />
      </section>

      {isAdmin ? (
        <section className="rounded-lg border border-seam bg-panel">
          <header className="border-b border-seam px-4 py-3">
            <h2 className="font-heading text-base font-semibold text-ink">{t('settingsHub.forAppliance')}</h2>
          </header>
          <HubRow
            to="/alerts"
            title={t('settingsHub.alertsTitle')}
            hint={t('settingsHub.alertsHint')}
            who={t('settingsHub.whoAllAdmins')}
            state={
              // W8C P4: an inbox that answered available:false, or did not answer, is unreachable, never 0
              // (same words as tileValue.unreachable; this page's strings live in system.json).
              inboxQ.isError || inboxQ.data?.available === false
                ? t('settingsHub.inboxUnreachable')
                : inboxQ.data
                  ? t('settingsHub.openCount', { count: inboxQ.data.items?.length ?? 0 })
                  : null
            }
          />
          <HubRow
            to="/settings/retention"
            title={t('settingsHub.retentionTitle', { defaultValue: 'Retention' })}
            hint={t('settingsHub.retentionHint', {
              defaultValue: 'How long activity, logs and evidence are kept.',
            })}
            who={t('settingsHub.whoAllAdmins')}
            state={null}
          />
          <HubRow
            to="/settings/timed-exceptions"
            title={t('settingsHub.timedExceptionsTitle', { defaultValue: 'Timed exceptions' })}
            hint={t('settingsHub.timedExceptionsHint', {
              defaultValue: 'Temporary site allows for everyone on this gateway.',
            })}
            who={t('settingsHub.whoAllAdmins')}
            state={null}
          />
          <HubRow
            to="/settings/email"
            title={t('settingsHub.emailTitle')}
            hint={t('settingsHub.emailHint')}
            who={t('settingsHub.whoSuperadmin')}
            state={mailQ.data?.configured ? t('settingsHub.mailOn') : t('settingsHub.mailOff')}
          />
          <HubRow
            to="/settings/own-monitoring"
            title={t('ownMonitoring.hubTitle')}
            hint={t('ownMonitoring.hubHint')}
            who={t('settingsHub.whoSuperadmin')}
            state={null}
          />
          <HubRow
            to="/settings/remote-access"
            title={t('settingsHub.remoteTitle')}
            hint={t('settingsHub.remoteHint')}
            who={t('settingsHub.whoAdmin')}
            state={sshQ.data?.mode ? String(sshQ.data.mode) : t('common.emptyValue')}
          />
          <HubRow
            to="/settings/licence"
            title={t('settingsHub.licenceTitle')}
            hint={t('settingsHub.licenceHint')}
            who={t('settingsHub.whoSuperadmin')}
            state={licenceQ.data?.plan || t('settingsHub.noLicence')}
          />
          <HubRow
            to="/network"
            title={t('settingsHub.networkTitle')}
            hint={t('settingsHub.networkHint')}
            who={t('settingsHub.whoAdmin')}
            state={t('settingsHub.networkLink')}
          />
        </section>
      ) : (
        <p className="text-sm text-ink-slate">{t('settingsHub.adminOnlyNote')}</p>
      )}
    </StandardPage>
  )
}
