import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { ROLE_OPTIONS, adminRoleLabels } from '../lib/adminRoles.js'

async function fetchConsoleRoleMap() {
  const { data } = await api.get('/api/v1/admin/identity/console-role-map')
  return data
}

/**
 * Superadmin-only directory group → console role mapping (W4-R / C14).
 */
export function ConsoleRolesPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const labels = useMemo(() => adminRoleLabels(t), [t])

  const [group, setGroup] = useState('')
  const [role, setRole] = useState('soc_analyst')
  const [confirmSuper, setConfirmSuper] = useState(false)
  const [pendingSuper, setPendingSuper] = useState(null)

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'console-role-map'],
    queryFn: fetchConsoleRoleMap,
  })

  const upsertMut = useMutation({
    mutationFn: async (body) => (await api.put('/api/v1/admin/identity/console-role-map', body)).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'console-role-map'] })
      toast(t('consoleRoles.saved'))
      setGroup('')
      setRole('soc_analyst')
      setConfirmSuper(false)
      setPendingSuper(null)
    },
    onError: (err) => {
      const detail = err?.response?.data?.detail
      toast(typeof detail === 'string' ? detail : t('consoleRoles.saveFailed'))
    },
  })

  const deleteMut = useMutation({
    mutationFn: async (g) =>
      (await api.delete('/api/v1/admin/identity/console-role-map', { data: { group: g } })).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'console-role-map'] })
      toast(t('consoleRoles.removed'))
    },
    onError: (err) => {
      const detail = err?.response?.data?.detail
      toast(typeof detail === 'string' ? detail : t('consoleRoles.removeFailed'))
    },
  })

  function submitAdd() {
    const g = group.trim()
    if (!g) return
    if (role === 'superadmin' && !confirmSuper) {
      setPendingSuper({ group: g, role })
      return
    }
    upsertMut.mutate({
      group: g,
      role,
      confirm_superadmin: role === 'superadmin' ? confirmSuper : false,
    })
  }

  const ordinary = data?.mappings || []
  const superMaps = data?.superadmin_mappings || []

  return (
    <div className="flex flex-col gap-4" data-testid="console-roles-panel">
      <Notice tone="info" title={t('consoleRoles.effectTitle')}>
        {t('consoleRoles.effectBody')}
      </Notice>

      {isError ? (
        <State kind="error" title={t('consoleRoles.loadError')} onAction={() => refetch()}>
          {error?.message}
        </State>
      ) : null}

      {isPending ? <State kind="skeleton" title={t('consoleRoles.title')} /> : null}

      {!isPending && !isError ? (
        <>
          <TableFrame label={t('consoleRoles.mappings')}>
            <TableHead>
              <TableRow>
                <TableCell header>{t('consoleRoles.colGroup')}</TableCell>
                <TableCell header>{t('consoleRoles.colRole')}</TableCell>
                <TableCell header>{t('consoleRoles.colActions')}</TableCell>
              </TableRow>
            </TableHead>
            <tbody>
              {ordinary.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={3}>{t('consoleRoles.empty')}</TableCell>
                </TableRow>
              ) : (
                ordinary.map((m) => (
                  <TableRow key={`${m.group}:${m.role}`}>
                    <TableCell>{m.group}</TableCell>
                    <TableCell>
                      <span className="font-medium">{m.role}</span>
                      <span className="block text-xs text-ink-faint">{labels[m.role] || ''}</span>
                    </TableCell>
                    <TableCell>
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => deleteMut.mutate(m.group)}
                        disabled={deleteMut.isPending}
                      >
                        {t('consoleRoles.remove')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </tbody>
          </TableFrame>

          <div
            className="rounded-md border border-amber-600/40 bg-amber-50/40 p-3 dark:bg-amber-950/20"
            data-testid="console-roles-superadmin-list"
          >
            <h3 className="text-sm font-semibold text-amber-900 dark:text-amber-100">
              {t('consoleRoles.superadminTitle')}
            </h3>
            <p className="mt-1 text-xs text-ink-slate">{t('consoleRoles.superadminHint')}</p>
            {superMaps.length === 0 ? (
              <p className="mt-2 text-sm text-ink-faint">{t('consoleRoles.superadminEmpty')}</p>
            ) : (
              <ul className="mt-2 space-y-2">
                {superMaps.map((m) => (
                  <li key={`sa:${m.group}`} className="flex items-center justify-between gap-2 text-sm">
                    <span>
                      <strong>{m.group}</strong> → superadmin
                    </span>
                    <Button
                      type="button"
                      variant="secondary"
                      onClick={() => deleteMut.mutate(m.group)}
                      disabled={deleteMut.isPending}
                    >
                      {t('consoleRoles.remove')}
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <Field
              id="console-role-group"
              label={t('consoleRoles.colGroup')}
              value={group}
              onChange={(e) => setGroup(e.target.value)}
              placeholder={t('consoleRoles.groupPlaceholder')}
              aria-describedby="console-role-group-name-hint"
            />
            <div className="flex flex-col gap-1.5">
              <label htmlFor="console-role-role" className="text-[0.8125rem] font-medium text-ink">
                {t('consoleRoles.colRole')}
              </label>
              <select
                id="console-role-role"
                className="w-full rounded-md border border-seam-strong bg-panel px-3 py-[9px] text-sm text-ink"
                value={role}
                onChange={(e) => {
                  setRole(e.target.value)
                  setConfirmSuper(false)
                }}
              >
                {ROLE_OPTIONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <Button type="button" onClick={submitAdd} disabled={upsertMut.isPending || !group.trim()}>
              {t('consoleRoles.add')}
            </Button>
          </div>
          <p id="console-role-group-name-hint" className="text-xs text-ink-slate">
            {t('consoleRoles.nameHint')}
          </p>
          {role === 'superadmin' ? (
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={confirmSuper}
                onChange={(e) => setConfirmSuper(e.target.checked)}
              />
              <span>{t('consoleRoles.confirmSuperadmin')}</span>
            </label>
          ) : null}
          <p className="text-xs text-ink-faint">{labels[role]}</p>
        </>
      ) : null}

      <Dialog
        open={Boolean(pendingSuper)}
        onClose={() => setPendingSuper(null)}
        title={t('consoleRoles.confirmSuperadminTitle')}
        description={t('consoleRoles.confirmSuperadminBody', { group: pendingSuper?.group || '' })}
      >
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={() => setPendingSuper(null)}>
            {t('consoleRoles.cancel')}
          </Button>
          <Button
            type="button"
            onClick={() => {
              if (!pendingSuper) return
              upsertMut.mutate({
                group: pendingSuper.group,
                role: 'superadmin',
                confirm_superadmin: true,
              })
            }}
          >
            {t('consoleRoles.confirmSuperadminAction')}
          </Button>
        </div>
      </Dialog>
    </div>
  )
}
