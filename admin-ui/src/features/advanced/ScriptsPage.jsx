import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { authCheck, getScriptExecutions, getScriptsRegistry, runScript } from '@/shared/lib/scriptsApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

function parseArgs(raw) {
  const t = raw.trim()
  if (!t) return []
  return t.split(/\s+/).filter(Boolean)
}

export default function ScriptsPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin, isSuperadmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [argsByScript, setArgsByScript] = useState({})
  const [runTarget, setRunTarget] = useState(null)

  const auth = useQuery({ queryKey: ['admin-auth-check'], queryFn: authCheck, enabled: isAdmin && isSuperadmin })
  const registry = useQuery({
    queryKey: ['admin-scripts-registry'],
    queryFn: getScriptsRegistry,
    enabled: isAdmin && isSuperadmin,
  })
  const executions = useQuery({
    queryKey: ['admin-scripts-executions'],
    queryFn: () => getScriptExecutions(40),
    enabled: isAdmin && isSuperadmin,
    refetchInterval: 10_000,
  })

  const runMut = useMutation({
    mutationFn: ({ name, args }) => runScript(name, args),
    onSuccess: () => {
      toast(t('scripts.running'))
      setRunTarget(null)
      void qc.invalidateQueries({ queryKey: ['admin-scripts-executions'] })
    },
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="scripts.title"
        pageSubtitleKey="scripts.subtitle"
        honesty="scripts.honesty"
      />
    )
  }

  if (!isSuperadmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleSuperadmin"
        titleKey="notAllowed.superadminTitle"
        bodyKey="notAllowed.superadminBody"
        pageTitleKey="scripts.title"
        pageSubtitleKey="scripts.subtitle"
        honesty="scripts.honesty"
      />
    )
  }

  const rows = Array.isArray(registry.data?.scripts) ? registry.data.scripts : []
  const history = Array.isArray(executions.data?.executions) ? executions.data.executions : []

  return (
    <AdvancedStandardPage title={t('scripts.title')} subtitle={t('scripts.subtitle')} honesty={t('scripts.honesty')}>
      {auth.isError ? (
        <State kind="error" title={t('scripts.authFailed')}>
          {formatApiError(auth.error)}
        </State>
      ) : null}

      <section className="rounded-lg border border-seam bg-panel">
        <header className="border-b border-seam px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">{t('scripts.runTitle')}</h2>
          <p className="text-xs text-ink-slate">{t('scripts.runHint')}</p>
        </header>
        {registry.isPending ? (
          <State kind="skeleton" />
        ) : registry.isError ? (
          <State kind="error" title={t('common.loadError')}>
            {formatApiError(registry.error)}
          </State>
        ) : rows.length === 0 ? (
          <State kind="empty" title={t('scripts.emptyRegistry')} />
        ) : (
          <TableFrame label={t('scripts.runTitle')}>
            <TableHead>
              <TableRow>
                <TableCell header>{t('scripts.colScript')}</TableCell>
                <TableCell header>{t('scripts.argsLabel')}</TableCell>
                <TableCell header className="w-28">
                  <span className="sr-only">{t('scripts.run')}</span>
                </TableCell>
              </TableRow>
            </TableHead>
            <tbody>
              {rows.map((row) => {
                const httpOk = Boolean(row.http_runnable)
                const disabled = row.mock_only || !httpOk
                let hint = row.mock_only ? t('scripts.mockOnly') : !httpOk ? t('scripts.hostOnly') : ''
                if (row.name === 'generate_jwt' && !httpOk) hint = t('scripts.devOnlyJwt')
                return (
                  <TableRow key={row.name}>
                    <TableCell>
                      <span className="font-mono text-xs">{row.name}</span>
                      {row.description ? <p className="mt-0.5 text-xs text-ink-slate">{row.description}</p> : null}
                      {hint ? <p className="mt-0.5 text-xs text-ink-faint">{hint}</p> : null}
                      {!row.executable_on_host && !row.mock_only ? (
                        <p className="mt-0.5 text-xs text-ink-faint">{t('scripts.hostOnly')}</p>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <Field
                        id={`script-args-${row.name}`}
                        aria-label={t('scripts.argsLabel')}
                        value={argsByScript[row.name] || ''}
                        onChange={(e) => setArgsByScript((s) => ({ ...s, [row.name]: e.target.value }))}
                        placeholder={row.args_hint || ''}
                        mono
                        disabled={disabled}
                      />
                    </TableCell>
                    <TableCell>
                      <Button variant="secondary" disabled={disabled || runMut.isPending} onClick={() => setRunTarget(row.name)}>
                        {t('scripts.run')}
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </tbody>
          </TableFrame>
        )}
      </section>

      <section className="rounded-lg border border-seam bg-panel">
        <header className="border-b border-seam px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">{t('scripts.historyTitle')}</h2>
          <p className="text-xs text-ink-slate">{t('scripts.historyHint')}</p>
        </header>
        {executions.isPending ? (
          <State kind="skeleton" />
        ) : executions.isError ? (
          <State kind="error" title={t('scripts.historyError')}>
            {formatApiError(executions.error)}
          </State>
        ) : history.length === 0 ? (
          <State kind="empty" title={t('scripts.emptyHistory')} />
        ) : (
          <TableFrame label={t('scripts.historyTitle')}>
            <TableHead>
              <TableRow>
                <TableCell header>{t('scripts.colScript')}</TableCell>
                <TableCell header>{t('scripts.colWhen')}</TableCell>
                <TableCell header>{t('scripts.colResult')}</TableCell>
              </TableRow>
            </TableHead>
            <tbody>
              {history.map((ex) => (
                <TableRow key={ex.id || `${ex.script_name}-${ex.started_at}`}>
                  <TableCell className="font-mono text-xs">{ex.script_name || ex.name}</TableCell>
                  <TableCell className="text-xs text-ink-slate">{ex.started_at || ex.finished_at || '—'}</TableCell>
                  <TableCell className="text-xs">{(ex.status ?? ex.exit_code) ?? '—'}</TableCell>
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
        )}
      </section>

      <Dialog
        open={Boolean(runTarget)}
        onClose={() => setRunTarget(null)}
        title={t('scripts.runConfirmTitle', { name: runTarget || '' })}
        description={t('scripts.runConfirmBody')}
        confirmLabel={t('scripts.run')}
        onConfirm={() => {
          if (!runTarget) return
          runMut.mutate({ name: runTarget, args: parseArgs(argsByScript[runTarget] || '') })
        }}
        confirmDisabled={runMut.isPending}
      />
    </AdvancedStandardPage>
  )
}
