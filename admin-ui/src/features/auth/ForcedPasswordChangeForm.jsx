import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { OneTimeCodeField } from './OneTimeCodeField.jsx'
import { PasswordPolicyNotice } from './PasswordPolicyNotice.jsx'
import { classifyAuthError, formatRetryAfter } from './parseAuthError.js'
import { PASSWORD_MIN_LENGTH, passwordPolicyClientHint } from './passwordPolicy.js'
import { forcedPasswordChangeRequest } from './signInApi.js'

/**
 * Forced password change after password_change_required (temporary password from a reset).
 * @param {{
 *   username: string,
 *   onSession: (data: object) => void,
 *   onEnrolmentRequired: (token: string) => void,
 *   onCancel?: () => void,
 * }} props
 */
export function ForcedPasswordChangeForm({ username, onSession, onEnrolmentRequired, onCancel }) {
  const { t } = useTranslation('people')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [needsCode, setNeedsCode] = useState(false)
  const [codeMode, setCodeMode] = useState(/** @type {'totp' | 'recovery'} */ ('totp'))
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)

  async function onSubmit(e) {
    e.preventDefault()
    setError('')
    const hint = passwordPolicyClientHint(newPassword, username)
    if (hint) {
      setError(t(`passwordPolicy.${hint}`))
      return
    }
    setPending(true)
    try {
      const body = {
        username,
        current_password: currentPassword,
        new_password: newPassword,
      }
      if (needsCode) {
        if (codeMode === 'recovery') body.recovery_code = code.trim()
        else body.totp_code = code.trim()
      }
      const data = await forcedPasswordChangeRequest(body)
      if (data?.session && data?.user) {
        onSession(data)
        return
      }
      setError(t('signIn.missingSession'))
    } catch (err) {
      const c = classifyAuthError(err)
      if (c.kind === 'totp_required') {
        setNeedsCode(true)
        setError(t('signIn.totpRequired'))
        return
      }
      if (c.kind === 'totp_enrollment_required' && c.enrollmentToken) {
        onEnrolmentRequired(c.enrollmentToken)
        return
      }
      if (c.kind === 'throttled') {
        const wait = formatRetryAfter(c.retryAfterSeconds)
        setError(wait ? t('signIn.throttledWait', { wait }) : c.detail)
        return
      }
      if (c.kind === 'invalid_code') {
        setError(t('signIn.invalidCode'))
        return
      }
      setError(c.detail || t('signIn.failed'))
    } finally {
      setPending(false)
    }
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-4" data-testid="forced-password-change">
      <Notice tone="info" title={t('signIn.forcedPasswordTitle')}>
        {t('signIn.forcedPasswordBody')}
      </Notice>
      <PasswordPolicyNotice />
      {error ? (
        <Notice tone="warning" title={t('signIn.errorTitle')}>
          {error}
        </Notice>
      ) : null}
      <Field id="fpc-user" label={t('signIn.usernameLabel')} value={username} disabled />
      <Field
        id="fpc-current"
        label={t('signIn.temporaryPassword')}
        type="password"
        autoComplete="current-password"
        value={currentPassword}
        onChange={(e) => setCurrentPassword(e.target.value)}
        disabled={pending}
      />
      <Field
        id="fpc-new"
        label={t('signIn.newPassword')}
        type="password"
        autoComplete="new-password"
        value={newPassword}
        onChange={(e) => setNewPassword(e.target.value)}
        disabled={pending}
      />
      {needsCode ? (
        <OneTimeCodeField
          mode={codeMode}
          onModeChange={(m) => {
            setCodeMode(m)
            setCode('')
          }}
          value={code}
          onChange={setCode}
          disabled={pending}
        />
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          disabled={pending || currentPassword.length < 1 || newPassword.length < PASSWORD_MIN_LENGTH}
        >
          {pending ? t('signIn.savingPassword') : t('signIn.saveNewPassword')}
        </Button>
        {onCancel ? (
          <Button type="button" variant="secondary" disabled={pending} onClick={onCancel}>
            {t('signIn.backToPassword')}
          </Button>
        ) : null}
      </div>
    </form>
  )
}
