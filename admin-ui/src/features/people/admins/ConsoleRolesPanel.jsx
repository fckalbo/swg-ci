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

// W9-4: the company provider, if one is configured (its groups map as `<alias>/<group>`).
async function fetchBrokerProvider() {
  const { data } = await api.get('/admin/identity/broker')
  return data?.configured === true && typeof data.alias === 'string' && data.alias
    ? { alias: data.alias, name: typeof data.display_name === 'string' && data.display_name ? data.display_name : data.alias }
    : null
}

// A brokered group never gets superadmin (W9-4 Q3); the list stays ROLE_OPTIONS otherwise.
const PROVIDER_ROLE_OPTIONS = ROLE_OPTIONS.filter((r) => r !== 'superadmin')

/** DELETE body: the provider travels only for a provider row. */
function removeBody(m) {
  return m.provider ? { group: m.group, provider: m.provider } : { group: m.group }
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
  const [source, setSource] = useState('')

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'console-role-map'],
    queryFn: fetchConsoleRoleMap,
  })
  // No provider (or its settings unreadable): the form stays directory-only, as before.
  const { data: provider } = useQuery({
    queryKey: ['admin', 'console-role-map', 'broker-provider'],
    queryFn: fetchBrokerProvider,
  })
  const providerAlias = provider?.alias && source === provider.alias ? provider.alias : ''
  const roleOptions = providerAlias ? PROVIDER_ROLE_OPTIONS : ROLE_OPTIONS

  const upsertMut = useMutation({
    mutationFn: async (body) => (await api.put('/api/v1/admin/identity/console-role-map', body)).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'console-role-map'] })
      toast(t('consoleRoles.saved'))
      setGroup('')
      setRole('soc_analyst')
      setConfirmSuper(false)
      setPendingSuper(null)
      setSource('')
    },
    onError: (err) => {
      const detail = err?.response?.data?.detail
      toast(typeof detail === 'string' ? detail : t('consoleRoles.saveFailed'))
    },
  })

  const deleteMut = useMutation({
    mutationFn: async (m) => (await api.delete('/api/v1/admin/identity/console-role-map', { data: removeBody(m) })).data,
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
    if (providerAlias) {
      if (role === 'superadmin') return
      upsertMut.mutate({ group: g, role, confirm_superadmin: false, provider: providerAlias })
      return
    }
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
                  <TableRow key={`${m.provider || ''}:${m.group}:${m.role}`}>
                    <TableCell>{m.provider ? m.label || `${m.provider}/${m.group}` : m.group}</TableCell>
                    <TableCell>
                      <span className="font-medium">{m.role}</span>
                      <span className="block text-xs text-ink-faint">{labels[m.role] || ''}</span>
                    </TableCell>
                    <TableCell>
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => deleteMut.mutate(m)}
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
                      onClick={() => deleteMut.mutate(m)}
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
            {provider ? (
              <div className="flex flex-col gap-1.5">
                {/* W9-4 placeholder copy: people.json strings land with W9-2. */}
                <label htmlFor="console-role-source" className="text-[0.8125rem] font-medium text-ink">
                  {t('consoleRoles.colSource', { defaultValue: 'Sign-in' })}
                </label>
                <select
                  id="console-role-source"
                  className="w-full rounded-md border border-seam-strong bg-panel px-3 py-[9px] text-sm text-ink"
                  value={source}
                  onChange={(e) => {
                    const next = e.target.value
                    setSource(next)
                    if (next && role === 'superadmin') setRole('soc_analyst')
                    setConfirmSuper(false)
                  }}
                >
                  <option value="">{t('consoleRoles.sourceDirectory', { defaultValue: 'Directory' })}</option>
                  <option value={provider.alias}>
                    {t('consoleRoles.sourceProvider', { name: provider.name, defaultValue: '{{name}} (company sign-in)' })}
                  </option>
                </select>
              </div>
            ) : null}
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
                {roleOptions.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <Button
              type="button"
              data-testid="console-role-add"
              onClick={submitAdd}
              disabled={upsertMut.isPending || !group.trim()}
            >
              {t('consoleRoles.add')}
            </Button>
          </div>
          <p id="console-role-group-name-hint" className="text-xs text-ink-slate">
            {t('consoleRoles.nameHint')}
          </p>
          {role === 'superadmin' && !providerAlias ? (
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
