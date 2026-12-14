import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { grantPairKey, refKey } from '@/features/access/accessRefs.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { WatchOnlyNotice } from '@/features/apps/components/WatchOnlyNotice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { AppsDomainChrome } from '@/features/apps/components/AppsDomainChrome.jsx'
import { CompileDialogs } from '@/features/apps/components/CompileDialogs.jsx'
import { GrantCycleButton } from '@/features/apps/components/GrantCycleButton.jsx'
import { LicensedCloudAppsGate } from '@/features/apps/components/LicensedCloudAppsGate.jsx'
import { PolicyActionBar } from '@/features/apps/components/PolicyActionBar.jsx'
import { useGroupCloudEditor } from '@/features/apps/hooks/useGroupCloudEditor.js'

export default function CloudAppsPage() {
  const { t } = useTranslation('apps')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const editor = useGroupCloudEditor()
  const readOnly = !canPolicyEdit

  return (
    <LicensedCloudAppsGate title={t('cloud.title')} subtitle={t('cloud.subtitle')}>
      <StandardPage
        title={t('cloud.title')}
        subtitle={t('cloud.subtitle')}
        honesty={t('cloud.honesty')}
        actions={
          <Chip tone="accent" className="uppercase tracking-wide">
            {t('badge.licensed')}
          </Chip>
        }
      >
        <AppsDomainChrome
          active="cloud"
          outsideStatus={editor.halfStatus}
          lastApplied={editor.lastCompileAt}
        />

        {!editor.halfEnforced ? <WatchOnlyNotice /> : null}

        {readOnly ? <Notice tone="viewOnly" roleName={t('roles.policyEditor')} /> : null}

        {editor.error ? (
          <State kind="error" title={t('cloud.loadError')}>
            {formatApiError(editor.error)}
          </State>
        ) : editor.pending ? (
          <State kind="skeleton" title={t('cloud.loading')} />
        ) : editor.groups.length === 0 || editor.systems.length === 0 ? (
          <State kind="empty" title={t('cloud.emptyTitle')}>
            {t('cloud.emptyBody')}{' '}
            <Link to="/groups" className="text-petrol underline-offset-2 hover:underline">
              {t('cloud.groupsLink')}
            </Link>
          </State>
        ) : (
          <div className="overflow-hidden rounded-lg border border-seam bg-panel">
            <p className="border-b border-seam px-4 py-2 text-xs text-ink-slate">{t('cloud.tableHint')}</p>
            <div className="grid gap-px bg-seam lg:grid-cols-[minmax(12rem,16rem)_1fr]">
              <div className="bg-panel p-3">
                <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-ink-slate">{t('cloud.teams')}</p>
                <ul className="flex max-h-[min(56vh,28rem)] flex-col gap-1 overflow-y-auto">
                  {editor.groups.map((g) => {
                    const active = editor.selected && refKey(g) === refKey(editor.selected)
                    return (
                      <li key={refKey(g)}>
                        <button
                          type="button"
                          onClick={() => editor.setSelectedKey(refKey(g))}
                          className={`flex w-full items-center justify-between rounded-md px-2 py-2 text-start text-sm ${active ? 'bg-petrol-wash font-medium text-petrol' : 'hover:bg-panel-sunk'}`}
                        >
                          <span className="truncate">{g.label}</span>
                        </button>
                      </li>
                    )
                  })}
                </ul>
              </div>
              <div className="bg-panel">
                <TableFrame label={t('cloud.title')}>
                  <TableHead>
                    <TableRow>
                      <TableCell header>{t('cloud.colApp')}</TableCell>
                      <TableCell header>{editor.selected?.label ?? t('cloud.colTeam')}</TableCell>
                    </TableRow>
                  </TableHead>
                  <tbody>
                    {editor.systems.map((s) => {
                      const pk = editor.selected ? grantPairKey(editor.selected, s) : ''
                      const effect = editor.draftEffects.get(pk) || 'none'
                      return (
                        <TableRow key={refKey(s)}>
                          <TableCell>
                            <span className="font-medium">{s.label}</span>
                            {s.host ? (
                              <span className="mt-0.5 block font-mono text-xs text-ink-slate">{s.host}</span>
                            ) : null}
                          </TableCell>
                          <TableCell>
                            <GrantCycleButton
                              effect={effect}
                              enforced={editor.halfEnforced}
                              disabled={readOnly}
                              onClick={() => editor.toggleSystem(s)}
                            />
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </tbody>
                </TableFrame>
                <p className="border-t border-seam px-4 py-2 text-xs text-ink-slate">
                  {t('cloud.appCount', { count: editor.systems.length })}
                </p>
              </div>
            </div>
            <PolicyActionBar
              dirty={editor.dirty}
              stats={editor.draftStats}
              readOnly={readOnly}
              checkPending={editor.checkMut.isPending}
              applyDisabled={!editor.dirty || editor.applyMut.isPending}
              onCancel={editor.cancelDraft}
              onCheck={() => {
                editor.setCheckOpen(true)
                editor.checkMut.mutate(undefined, {
                  onError: (err) => toast(formatApiError(err)),
                })
              }}
              onApply={() => {
                editor.setApplyOpen(true)
                editor.setApplyResult(null)
              }}
            />
          </div>
        )}

        <CompileDialogs
          checkOpen={editor.checkOpen}
          onCheckClose={() => editor.setCheckOpen(false)}
          checkSummary={editor.checkSummary}
          checkUsedOverlay={editor.checkUsedOverlay}
          checkPending={editor.checkMut.isPending}
          applyOpen={editor.applyOpen}
          onApplyClose={() => editor.setApplyOpen(false)}
          applyPending={editor.applyMut.isPending}
          applyResult={editor.applyResult}
          onApply={() =>
            editor.applyMut.mutate(undefined, {
              onSuccess: (res) => {
                if (res?.status === 'ok' || res?.status === 'noop') toast(t('policy.applySuccess'))
                editor.setApplyOpen(false)
              },
              onError: (err) => toast(formatApiError(err)),
            })
          }
        />

        <p className="text-xs text-ink-slate">
          <Link to="/apps/cloud-rules" className="text-petrol underline-offset-2 hover:underline">
            {t('cloud.rulesLink')}
          </Link>
        </p>
      </StandardPage>
    </LicensedCloudAppsGate>
  )
}
