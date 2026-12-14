import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { PasswordPolicyNotice } from './PasswordPolicyNotice.jsx'
import { classifyAuthError, formatRetryAfter } from './parseAuthError.js'
import { PASSWORD_MIN_LENGTH, passwordPolicyClientHint } from './passwordPolicy.js'

/**
 * Own password change for the user menu (interactive session cookie only).
 * Hidden for SSO operators — their identity provider owns the password.
 * @param {{
 *   open: boolean,
 *   onClose: () => void,
 *   username?: string,
 *   isSso?: boolean,
 * }} props
 */
export function ChangePasswordDialog({ open, onClose, username = '', isSso = false }) {
  const { t } = useTranslation(['people', 'translation'])
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [pwdErr, setPwdErr] = useState('')

  function clearAndClose() {
    setCurrentPw('')
    setNewPw('')
    setPwdErr('')
    onClose()
  }

  const pwdMut = useMutation({
    mutationFn: async () => {
      const { data } = await api.put('/api/user/change-password', {
        current_password: currentPw,
        new_password: newPw,
      })
      return data
    },
    onSuccess: () => clearAndClose(),
    onError: (err) => {
      const c = classifyAuthError(err)
      if (c.kind === 'throttled') {
        const wait = formatRetryAfter(c.retryAfterSeconds)
        setPwdErr(wait ? t('signIn.throttledWait', { wait }) : c.detail)
        return
      }
      setPwdErr(c.detail || err?.message || t('common.failed'))
    },
  })

  if (isSso) {
    return (
      <Dialog
        open={open}
        title={t('password.title')}
        description={t('signIn.ssoOwnsPassword')}
        onClose={clearAndClose}
        confirmLabel={t('common.close', { defaultValue: 'Close' })}
        onConfirm={clearAndClose}
      />
    )
  }

  return (
    <Dialog
      open={open}
      title={t('password.title')}
      description={t('passwordPolicy.dialogDescription')}
      onClose={() => {
        if (!pwdMut.isPending) clearAndClose()
      }}
      onConfirm={() => {
        setPwdErr('')
        const hint = passwordPolicyClientHint(newPw, username)
        if (hint) {
          setPwdErr(t(`passwordPolicy.${hint}`))
          return
        }
        pwdMut.mutate()
      }}
      confirmLabel={pwdMut.isPending ? t('common.saving') : t('common.save')}
      confirmDisabled={pwdMut.isPending || newPw.length < PASSWORD_MIN_LENGTH || currentPw.length < 1}
    >
      <div className="grid gap-3" data-testid="change-password-dialog">
        <PasswordPolicyNotice />
        {pwdErr ? (
          <p className="text-sm text-block" role="alert">
            {pwdErr}
          </p>
        ) : null}
        <Field
          id="cpw"
          label={t('password.current')}
          type="password"
          value={currentPw}
          onChange={(event) => setCurrentPw(event.target.value)}
          autoComplete="current-password"
        />
        <Field
          id="npw"
          label={t('password.new')}
          type="password"
          value={newPw}
          onChange={(event) => setNewPw(event.target.value)}
          autoComplete="new-password"
        />
      </div>
    </Dialog>
  )
}
