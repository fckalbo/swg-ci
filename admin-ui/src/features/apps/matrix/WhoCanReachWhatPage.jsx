import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { grantPairKey, refKey } from '@/features/access/accessRefs.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { AppsDomainChrome } from '@/features/apps/components/AppsDomainChrome.jsx'
import { WatchOnlyNotice } from '@/features/apps/components/WatchOnlyNotice.jsx'
import { CompileDialogs } from '@/features/apps/components/CompileDialogs.jsx'
import { GrantCycleButton } from '@/features/apps/components/GrantCycleButton.jsx'
import { LicensedCloudAppsGate } from '@/features/apps/components/LicensedCloudAppsGate.jsx'
import { PolicyActionBar } from '@/features/apps/components/PolicyActionBar.jsx'
import { useMatrixEditor } from '@/features/apps/hooks/useMatrixEditor.js'

export default function WhoCanReachWhatPage() {
  const { t } = useTranslation('apps')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const editor = useMatrixEditor()
  const readOnly = !canPolicyEdit

  return (
    <LicensedCloudAppsGate title={t('matrix.title')} subtitle={t('matrix.subtitle')}>
      <StandardPage
        title={t('matrix.title')}
        subtitle={t('matrix.subtitle')}
        honesty={t('matrix.honesty')}
        actions={
          <Chip tone="accent" className="uppercase tracking-wide">
            {t('badge.licensed')}
          </Chip>
        }
      >
        <AppsDomainChrome
          active="matrix"
          outsideStatus={editor.halfStatus}
          lastApplied={editor.lastCompileAt}
        />

        {!editor.halfEnforced || !editor.pomeriumEnforced ? <WatchOnlyNotice /> : null}

        {readOnly ? <Notice tone="viewOnly" roleName={t('roles.policyEditor')} /> : null}

        {editor.error ? (
          <State kind="error" title={t('matrix.loadError')}>
            {[formatApiError(editor.error), t('matrix.errorKeepsWorking')].join(' ')}
          </State>
        ) : editor.pending ? (
          <State kind="skeleton" title={t('matrix.loading')} />
        ) : editor.groups.length === 0 || editor.systems.length === 0 ? (
          <State kind="empty" title={t('matrix.emptyTitle')}>
            {t('matrix.emptyBody')}{' '}
            <Link to="/groups" className="text-petrol underline-offset-2 hover:underline">
              {t('cloud.groupsLink')}
            </Link>
          </State>
        ) : (
          <div className="overflow-hidden rounded-lg border border-seam bg-panel">
            <p className="border-b border-seam px-4 py-2 text-xs text-ink-slate">
              {t('matrix.counts', {
                groups: editor.counts.groups,
                apps: editor.counts.systems,
                rules: editor.counts.grants,
              })}
            </p>
            <div className="max-h-[min(70vh,48rem)] overflow-auto">
              <TableFrame label={t('matrix.title')}>
                <TableHead>
                  <TableRow>
                    <TableCell header>{t('matrix.colTeam')}</TableCell>
                    {editor.systems.map((s) => (
                      <TableCell key={refKey(s)} header>
                        <span className="block font-medium">{s.dupHint ? `${s.label} · ${s.dupHint}` : s.label}</span>
                        <span className="text-[10px] font-normal text-ink-slate">
                          {s.kind === 'private_app' || s.half === 'inside'
                            ? t('matrix.privateApp')
                            : t('matrix.cloudApp')}
                        </span>
                      </TableCell>
                    ))}
                  </TableRow>
                </TableHead>
                <tbody>
                  {editor.groups.map((g) => (
                    <TableRow key={refKey(g)}>
                      <TableCell>
                        <span className="font-medium">{g.label}</span>
                      </TableCell>
                      {editor.systems.map((s) => {
                        const pk = grantPairKey(g, s)
                        const effect = editor.draftEffects.get(pk) || 'none'
                        return (
                          <TableCell key={pk} className="text-center">
                            <GrantCycleButton
                              effect={effect}
                              enforced={editor.cellEnforced(s)}
                              disabled={readOnly}
                              onClick={() => editor.toggleCell(g, s)}
                            />
                          </TableCell>
                        )
                      })}
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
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
                editor.checkMut.mutate(undefined, { onError: (err) => toast(formatApiError(err)) })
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
      </StandardPage>
    </LicensedCloudAppsGate>
  )
}
