import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'
import { siteRoleLabelKey } from './lib/siteRoleLabel.js'

export default function SitesPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin } = useAuth()
  const q = useQuery({
    queryKey: ['admin', 'fleet', 'sites'],
    queryFn: async () => (await api.get('/api/v1/fleet/sites')).data,
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="sites.title"
        pageSubtitleKey="sites.subtitle"
      />
    )
  }

  const sites = q.data?.sites || []
  const honesty = q.data?.honesty || t('sites.emptyHonesty')
  const pageHonesty = sites.length > 0 ? honesty : undefined

  return (
    <AdvancedStandardPage title={t('sites.title')} subtitle={t('sites.subtitle')} honesty={pageHonesty}>
      {q.isPending ? (
        <State kind="skeleton" />
      ) : q.isError ? (
        <State kind="error" title={t('common.loadError')} onAction={() => void q.refetch()} actionLabel={t('common.refresh')}>
          {formatApiError(q.error)}
        </State>
      ) : sites.length === 0 ? (
        <State kind="empty" title={honesty} />
      ) : (
        <TableFrame label={t('sites.title')}>
          <TableHead>
            <TableRow>
              <TableCell header>{t('sites.colName')}</TableCell>
              <TableCell header>{t('sites.colRole')}</TableCell>
              <TableCell header>{t('sites.colPcs')}</TableCell>
            </TableRow>
          </TableHead>
          <tbody>
            {sites.map((s) => {
              const roleKey = siteRoleLabelKey(s.role)
              const roleLabel = roleKey ? t(roleKey) : s.role || '—'
              return (
                <TableRow key={s.site_id || s.name}>
                  <TableCell className="font-medium text-ink">{s.name || s.site_id}</TableCell>
                  <TableCell className="text-sm text-ink-slate">
                    {roleLabel}
                    {s.mgmt_ip ? (
                      <>
                        {' '}
                        · <span className="font-mono text-xs">{s.mgmt_ip}</span>
                      </>
                    ) : null}
                    {s.data_ip ? (
                      <>
                        {' '}
                        · <span className="font-mono text-xs">{s.data_ip}</span>
                      </>
                    ) : null}
                  </TableCell>
                  <TableCell className="tabular-nums">{s.pc_count ?? s.endpoints ?? '—'}</TableCell>
                </TableRow>
              )
            })}
          </tbody>
        </TableFrame>
      )}
    </AdvancedStandardPage>
  )
}
