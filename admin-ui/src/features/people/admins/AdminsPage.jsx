import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { addAdminUser, deleteAdminUser, getAdminUsers } from '@/shared/lib/adminApi.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { NotAllowed } from '@/components/ksar/NotAllowed.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { Segmented } from '@/components/ksar/Segmented.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { PasswordPolicyNotice } from '@/features/auth/PasswordPolicyNotice.jsx'
import { PASSWORD_MIN_LENGTH } from '@/features/auth/passwordPolicy.js'
import { adminRoleLabels, ROLE_OPTIONS } from '../lib/adminRoles.js'
import { adminsSurface } from '../lib/adminsSurface.js'
import { adminUserState } from '../lib/adminUserState.js'
import {
  getOwnerMetricsTokens,
  resetAdminPassword,
  resetAdminSecondStep,
  setAdminDisabled,
  setAdminRoles,
} from '../lib/adminAccountsApi.js'
import { ApiTokensPanel } from './ApiTokensPanel.jsx'
import { CompanySignInPanel } from './CompanySignInPanel.jsx'
import { ConsoleRolesPanel } from './ConsoleRolesPanel.jsx'
import { ConsoleSecurityPanel } from './ConsoleSecurityPanel.jsx'

/** Normalize admin users API response to a row array. @param {unknown} data */
function normalizeRows(data) {
  if (!data) return []
  if (Array.isArray(data)) return data
  if (Array.isArray(data.users)) return data.users
  return []
}

function formatDeadline(ts, t) {
  if (ts == null) return null
  try {
    return new Date(ts * (ts < 1e12 ? 1000 : 1)).toLocaleString()
  } catch {
    return t('adminUsers.unknownDeadline')
  }
}

export default function AdminsPage() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const { user, isSuperadmin, isAdmin, hydrated } = useAuth()
  const qc = useQueryClient()
  const [tab, setTab] = useState('accounts')
  const [openCreate, setOpenCreate] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRoles, setNewRoles] = useState([])
  const [page, setPage] = useState(1)
  const [pageSize] = useState(50)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [resetPwTarget, setResetPwTarget] = useState(null)
  const [resetPwValue, setResetPwValue] = useState('')
  const [lockTarget, setLockTarget] = useState(null)
  const [rolesTarget, setRolesTarget] = useState(null)
  const [rolesDraft, setRolesDraft] = useState([])
  const [totpResetTarget, setTotpResetTarget] = useState(null)
  const [actionError, setActionError] = useState('')

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'users'],
    queryFn: () => getAdminUsers(),
    enabled: isSuperadmin,
  })

  function invalidateUsers() {
    qc.invalidateQueries({ queryKey: ['admin', 'users'] })
  }

  function showApiRefusal(err, fallback) {
    const detail = err?.response?.data?.detail
    const msg = typeof detail === 'string' ? detail : err?.message || fallback
    setActionError(msg)
    toast(msg)
  }

  const createMut = useMutation({
    mutationFn: () =>
      addAdminUser({
        username: newUsername.trim(),
        password: newPassword,
        roles: newRoles,
      }),
    onSuccess: () => {
      invalidateUsers()
      toast(t('adminUsers.createOk'))
      setOpenCreate(false)
      setNewUsername('')
      setNewPassword('')
      setNewRoles([])
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.createFailed')),
  })

  const deleteMut = useMutation({
    mutationFn: (username) => deleteAdminUser(username),
    onSuccess: () => {
      setDeleteTarget(null)
      invalidateUsers()
      toast(t('adminUsers.deleteOk'))
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.deleteFailed')),
  })

  // W9-2 (one revoke list): the reset also stops this owner's customer metrics feeds; say how many.
  const resetMetricsQ = useQuery({
    queryKey: ['admin', 'metrics-export', 'owner-tokens', resetPwTarget],
    queryFn: () => getOwnerMetricsTokens(resetPwTarget),
    enabled: Boolean(resetPwTarget),
    staleTime: 0,
  })
  const resetMetricsCount = Number(resetMetricsQ.data?.metrics_tokens) || 0

  const resetPwMut = useMutation({
    mutationFn: () => resetAdminPassword(resetPwTarget, { new_password: resetPwValue }),
    onSuccess: () => {
      setResetPwTarget(null)
      setResetPwValue('')
      invalidateUsers()
      toast(t('adminUsers.resetPasswordOk'))
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.resetPasswordFailed')),
  })

  const lockMut = useMutation({
    mutationFn: ({ username, disabled }) => setAdminDisabled(username, { disabled }),
    onSuccess: (_d, vars) => {
      setLockTarget(null)
      invalidateUsers()
      toast(vars.disabled ? t('adminUsers.lockOk') : t('adminUsers.unlockOk'))
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.lockFailed')),
  })

  const rolesMut = useMutation({
    mutationFn: () => setAdminRoles(rolesTarget, { roles: rolesDraft }),
    onSuccess: () => {
      setRolesTarget(null)
      invalidateUsers()
      toast(t('adminUsers.rolesOk'))
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.rolesFailed')),
  })

  const totpResetMut = useMutation({
    mutationFn: (username) => resetAdminSecondStep(username),
    onSuccess: () => {
      setTotpResetTarget(null)
      invalidateUsers()
      toast(t('adminUsers.totpResetOk'))
      setActionError('')
    },
    onError: (err) => showApiRefusal(err, t('adminUsers.totpResetFailed')),
  })

  const rows = normalizeRows(data)
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize))
  const pageRows = rows.slice((page - 1) * pageSize, page * pageSize)

  useEffect(() => {
    setPage(1)
  }, [rows.length, pageSize])

  useEffect(() => {
    if (page > totalPages) setPage(totalPages)
  }, [page, totalPages])

  const surface = adminsSurface({ hydrated, isAdmin, isSuperadmin })

  if (surface === 'loading') {
    return <State kind="skeleton" title={t('adminUsers.title')} />
  }

  if (surface === 'notAllowed') {
    return (
      <StandardPage title={t('adminUsers.title')} subtitle={t('adminUsers.subtitle')}>
        <NotAllowed role={t('shell.roleSuperadmin', { defaultValue: 'super admin' })}>
          {t('adminUsers.notAllowed')}
        </NotAllowed>
      </StandardPage>
    )
  }

  function toggleRole(r, list, setList) {
    setList((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]))
  }

  function stateChips(u) {
    const st = adminUserState(u)
    const chips = []
    chips.push(
      <Chip key="life" tone={st.locked ? 'block' : 'allow'}>
        {st.locked ? t('adminUsers.stateLocked') : t('adminUsers.stateActive')}
      </Chip>,
    )
    if (st.mustChangePassword === true) {
      chips.push(
        <Chip key="mcp" tone="safe">
          {t('adminUsers.stateMustChangePassword')}
        </Chip>,
      )
    } else if (st.mustChangePassword === null) {
      /* API gap — do not invent */
    }
    if (st.secondStepEnrolled === true) {
      chips.push(
        <Chip key="2s" tone="accent">
          {t('adminUsers.stateSecondStepYes')}
        </Chip>,
      )
    } else if (st.secondStepEnrolled === false) {
      chips.push(
        <Chip key="2s" tone="safe">
          {t('adminUsers.stateSecondStepNo')}
        </Chip>,
      )
    }
    if (st.enrollDeadline != null) {
      chips.push(
        <Chip key="dl" tone="safe">
          {t('adminUsers.stateEnrollBy', { when: formatDeadline(st.enrollDeadline, t) })}
        </Chip>,
      )
    }
    return chips
  }

  return (
    <StandardPage
      title={t('adminUsers.title')}
      subtitle={t('adminUsers.subtitleHonest')}
      actions={
        tab === 'accounts' ? (
          <Button type="button" onClick={() => setOpenCreate(true)}>
            {t('adminUsers.addUser')}
          </Button>
        ) : null
      }
    >
      <Segmented
        label={t('adminUsers.title')}
        value={tab}
        onChange={setTab}
        options={[
          { value: 'accounts', label: t('adminUsers.tabAccounts') },
          { value: 'roles', label: t('adminUsers.tabConsoleRoles') },
          // W9-4 placeholder copy (people.json lands with W9-2).
          { value: 'company-sign-in', label: t('adminUsers.tabCompanySignIn', { defaultValue: 'Company sign-in' }) },
          { value: 'security', label: t('adminUsers.tabSecurity') },
          { value: 'tokens', label: t('adminUsers.tabTokens') },
        ]}
      />

      {tab === 'roles' ? <ConsoleRolesPanel /> : null}
      {tab === 'company-sign-in' ? <CompanySignInPanel /> : null}
      {tab === 'security' ? <ConsoleSecurityPanel /> : null}
      {tab === 'tokens' ? <ApiTokensPanel /> : null}

      {tab === 'accounts' ? (
        <>
          {actionError ? (
            <Notice tone="warning" title={t('adminUsers.apiRefusalTitle')}>
              {actionError}
            </Notice>
          ) : null}

          <p className="text-xs text-ink-faint">{t('adminUsers.stateFieldsNote')}</p>

          {isError ? (
            <State kind="error" title={t('adminUsers.loadError')} onAction={() => refetch()}>
              {error?.message}
            </State>
          ) : null}

          {isPending ? <State kind="skeleton" title={t('adminUsers.directoryTitle')} /> : null}

          {!isPending && !isError && rows.length === 0 ? (
            <State kind="empty" title={t('adminUsers.emptyTitle')}>
              {t('adminUsers.emptySubtitle')}
            </State>
          ) : null}

          {!isPending && !isError && rows.length > 0 ? (
            <>
              <TableFrame label={t('adminUsers.directoryTitle')}>
                <TableHead>
                  <TableRow>
                    <TableCell header>{t('adminUsers.colUsername')}</TableCell>
                    <TableCell header>{t('adminUsers.colRoles')}</TableCell>
                    <TableCell header>{t('adminUsers.colState')}</TableCell>
                    <TableCell header>{t('adminUsers.colCreated')}</TableCell>
                    <TableCell header>{t('adminUsers.colActions')}</TableCell>
                  </TableRow>
                </TableHead>
                <tbody>
                  {pageRows.map((u, idx) => {
                    const uname = u.username ?? u.user_id ?? ''
                    const self = uname === user?.username
                    return (
                      <TableRow key={uname || idx}>
                        <TableCell host>{uname || '—'}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {(u.roles ?? []).map((r) => (
                              <Chip key={r} tone="accent" title={adminRoleLabels(t)[r] || r}>
                                {r}
                              </Chip>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">{stateChips(u)}</div>
                        </TableCell>
                        <TableCell>{u.created_at ? new Date(u.created_at).toLocaleString() : '—'}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            <Button
                              type="button"
                              variant="secondary"
                             
                              onClick={() => {
                                setResetPwTarget(uname)
                                setResetPwValue('')
                                setActionError('')
                              }}
                            >
                              {t('adminUsers.resetPassword')}
                            </Button>
                            <Button
                              type="button"
                              variant="secondary"
                             
                              disabled={self && !u.disabled}
                              onClick={() => {
                                setLockTarget({ username: uname, disabled: !u.disabled })
                                setActionError('')
                              }}
                            >
                              {u.disabled ? t('adminUsers.unlock') : t('adminUsers.lock')}
                            </Button>
                            <Button
                              type="button"
                              variant="secondary"
                             
                              onClick={() => {
                                setRolesTarget(uname)
                                setRolesDraft([...(u.roles || [])])
                                setActionError('')
                              }}
                            >
                              {t('adminUsers.changeRoles')}
                            </Button>
                            <Button
                              type="button"
                              variant="secondary"
                             
                              onClick={() => {
                                setTotpResetTarget(uname)
                                setActionError('')
                              }}
                            >
                              {t('adminUsers.resetSecondStep')}
                            </Button>
                            <Button
                              type="button"
                              variant="danger"
                             
                              disabled={deleteMut.isPending || self}
                              onClick={() => {
                                setDeleteTarget(uname)
                                setActionError('')
                              }}
                            >
                              {t('common.delete')}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </tbody>
              </TableFrame>
              {totalPages > 1 ? (
                <p className="text-xs text-ink-faint">{t('adminUsers.page', { page, total: totalPages })}</p>
              ) : null}
            </>
          ) : null}

          <Drawer
            open={openCreate}
            title={t('adminUsers.newAdminTitle')}
            onClose={() => !createMut.isPending && setOpenCreate(false)}
            footer={
              <>
                <Button type="button" variant="ghost" disabled={createMut.isPending} onClick={() => setOpenCreate(false)}>
                  {t('common.cancel', { defaultValue: 'Cancel' })}
                </Button>
                <Button
                  type="button"
                  disabled={
                    createMut.isPending ||
                    newUsername.trim().length < 1 ||
                    newPassword.length < PASSWORD_MIN_LENGTH ||
                    newRoles.length < 1
                  }
                  onClick={() => createMut.mutate()}
                >
                  {createMut.isPending ? t('adminUsers.creating') : t('adminUsers.create')}
                </Button>
              </>
            }
          >
            <p className="mb-4 text-sm text-ink-slate">{t('adminUsers.newAdminDescription')}</p>
            <div className="flex flex-col gap-4">
              <PasswordPolicyNotice />
              <Field id="nu" label={t('adminUsers.username')} value={newUsername} onChange={(e) => setNewUsername(e.target.value)} />
              <Field
                id="np"
                label={t('adminUsers.password')}
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                hint={t('adminUsers.passwordMin')}
              />
              <fieldset className="flex flex-col gap-2">
                <legend className="text-sm font-medium text-ink">{t('adminUsers.roles')}</legend>
                {ROLE_OPTIONS.map((r) => (
                  <label key={r} className="flex cursor-pointer items-center gap-2 text-sm">
                    <input type="checkbox" checked={newRoles.includes(r)} onChange={() => toggleRole(r, newRoles, setNewRoles)} />
                    <span className="font-mono text-xs">{r}</span>
                    <span className="text-ink-faint">{adminRoleLabels(t)[r]}</span>
                  </label>
                ))}
                <p className="text-xs text-ink-slate" data-testid="backup-role-row">
                  {t('adminUsers.backupPermission', 'Policy backup')}: {adminRoleLabels(t).backup}
                </p>
              </fieldset>
              {createMut.isError ? (
                <p className="text-sm text-block">{createMut.error?.response?.data?.detail ?? createMut.error?.message}</p>
              ) : null}
            </div>
          </Drawer>

          <Dialog
            open={Boolean(deleteTarget)}
            title={t('adminUsers.deleteDialogTitle')}
            description={t('adminUsers.deleteDialogSessions', { username: deleteTarget ?? '' })}
            danger
            confirmText={deleteTarget || ''}
            onClose={() => !deleteMut.isPending && setDeleteTarget(null)}
            onConfirm={() => deleteTarget && deleteMut.mutate(deleteTarget)}
            confirmLabel={t('common.delete')}
            confirmDisabled={deleteMut.isPending}
          />

          <Dialog
            open={Boolean(resetPwTarget)}
            title={t('adminUsers.resetPasswordTitle')}
            description={t('adminUsers.resetPasswordBody', { username: resetPwTarget ?? '' })}
            onClose={() => !resetPwMut.isPending && setResetPwTarget(null)}
            onConfirm={() => resetPwMut.mutate()}
            confirmLabel={resetPwMut.isPending ? t('adminUsers.saving') : t('adminUsers.resetPassword')}
            confirmDisabled={resetPwMut.isPending || resetPwValue.length < PASSWORD_MIN_LENGTH}
            inline
          >
            {resetMetricsCount > 0 ? (
              <p className="text-sm text-ink" data-testid="reset-metrics-tokens">
                {t('adminUsers.resetMetricsTokens', { count: resetMetricsCount, username: resetPwTarget ?? '' })}
              </p>
            ) : null}
            <PasswordPolicyNotice />
            <Field
              id="rpw"
              label={t('adminUsers.temporaryPassword')}
              type="password"
              value={resetPwValue}
              onChange={(e) => setResetPwValue(e.target.value)}
              autoComplete="new-password"
            />
          </Dialog>

          <Dialog
            open={Boolean(lockTarget)}
            title={lockTarget?.disabled ? t('adminUsers.lockTitle') : t('adminUsers.unlockTitle')}
            description={
              lockTarget?.disabled
                ? t('adminUsers.lockBody', { username: lockTarget?.username ?? '' })
                : t('adminUsers.unlockBody', { username: lockTarget?.username ?? '' })
            }
            danger={Boolean(lockTarget?.disabled)}
            onClose={() => !lockMut.isPending && setLockTarget(null)}
            onConfirm={() => lockTarget && lockMut.mutate(lockTarget)}
            confirmLabel={lockTarget?.disabled ? t('adminUsers.lock') : t('adminUsers.unlock')}
            confirmDisabled={lockMut.isPending}
          />

          <Dialog
            open={Boolean(rolesTarget)}
            title={t('adminUsers.changeRolesTitle')}
            description={t('adminUsers.changeRolesBody', { username: rolesTarget ?? '' })}
            onClose={() => !rolesMut.isPending && setRolesTarget(null)}
            onConfirm={() => rolesMut.mutate()}
            confirmLabel={rolesMut.isPending ? t('adminUsers.saving') : t('adminUsers.changeRoles')}
            confirmDisabled={rolesMut.isPending || rolesDraft.length < 1}
            inline
          >
            <fieldset className="flex flex-col gap-2">
              <legend className="text-sm font-medium text-ink">{t('adminUsers.roles')}</legend>
              {ROLE_OPTIONS.map((r) => (
                <label key={r} className="flex cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={rolesDraft.includes(r)}
                    onChange={() =>
                      setRolesDraft((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]))
                    }
                  />
                  <span className="font-mono text-xs">{r}</span>
                  <span className="text-ink-faint">{adminRoleLabels(t)[r]}</span>
                </label>
              ))}
            </fieldset>
          </Dialog>

          <Dialog
            open={Boolean(totpResetTarget)}
            title={t('adminUsers.resetSecondStepTitle')}
            description={t('adminUsers.resetSecondStepBody', { username: totpResetTarget ?? '' })}
            danger
            onClose={() => !totpResetMut.isPending && setTotpResetTarget(null)}
            onConfirm={() => totpResetTarget && totpResetMut.mutate(totpResetTarget)}
            confirmLabel={t('adminUsers.resetSecondStep')}
            confirmDisabled={totpResetMut.isPending}
          />
        </>
      ) : null}
    </StandardPage>
  )
}
