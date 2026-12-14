import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { classifyAuthError } from './parseAuthError.js'
import { RecoveryCodesOnce } from './RecoveryCodesOnce.jsx'
import {
  totpCompleteEnrollmentRequest,
  totpConfirmEnrollmentRequest,
  totpEnrollRequest,
} from './signInApi.js'

/**
 * First enrolment after login returns totp_enrollment_required + enrollment_token.
 * Secret / otpauth / recovery codes stay in component state only.
 * Session cookie is issued only after the admin acknowledges the recovery codes.
 * @param {{
 *   enrollmentToken: string,
 *   onSession: (data: { session?: boolean, user?: object }) => void,
 *   onCancel?: () => void,
 * }} props
 */
export function EnrolmentPanel({ enrollmentToken, onSession, onCancel }) {
  const { t } = useTranslation('people')
  const [phase, setPhase] = useState('loading') // loading | secret | recovery | error
  const [secret, setSecret] = useState('')
  const [otpauthUri, setOtpauthUri] = useState('')
  const [code, setCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState(null)
  const [completionToken, setCompletionToken] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)

  useEffect(() => {
    let cancelled = false
    async function load() {
      setPhase('loading')
      setError('')
      try {
        const data = await totpEnrollRequest({ enrollment_token: enrollmentToken })
        if (cancelled) return
        setSecret(String(data?.secret || ''))
        setOtpauthUri(String(data?.otpauth_uri || ''))
        setPhase('secret')
      } catch (err) {
        if (cancelled) return
        const c = classifyAuthError(err)
        setError(c.detail || t('signIn.enrolLoadFailed'))
        setPhase('error')
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [enrollmentToken, t])

  async function onConfirm(e) {
    e.preventDefault()
    setError('')
    setPending(true)
    try {
      const data = await totpConfirmEnrollmentRequest({
        enrollment_token: enrollmentToken,
        totp_code: code.trim(),
      })
      const codes = Array.isArray(data?.recovery_codes) ? data.recovery_codes : []
      setRecoveryCodes(codes)
      setCompletionToken(String(data?.completion_token || ''))
      setSecret('')
      setOtpauthUri('')
      setCode('')
      setPhase('recovery')
    } catch (err) {
      const c = classifyAuthError(err)
      setError(c.detail || t('signIn.enrolConfirmFailed'))
    } finally {
      setPending(false)
    }
  }

  async function onAcknowledgeSaved() {
    setError('')
    setPending(true)
    try {
      const data = await totpCompleteEnrollmentRequest({ completion_token: completionToken })
      setRecoveryCodes(null)
      setCompletionToken('')
      onSession(data)
    } catch (err) {
      const c = classifyAuthError(err)
      setError(c.detail || t('signIn.enrolCompleteFailed'))
      setPending(false)
    }
  }

  if (phase === 'loading') {
    return <State kind="skeleton" title={t('signIn.enrolTitle')} />
  }

  if (phase === 'error') {
    return (
      <State kind="error" title={t('signIn.enrolTitle')} onAction={onCancel}>
        {error}
      </State>
    )
  }

  if (phase === 'recovery' && recoveryCodes) {
    return (
      <div className="flex flex-col gap-3">
        {error ? (
          <Notice tone="warning" title={t('signIn.errorTitle')}>
            {error}
          </Notice>
        ) : null}
        <RecoveryCodesOnce
          codes={recoveryCodes}
          onContinue={() => {
            if (!pending) void onAcknowledgeSaved()
          }}
        />
      </div>
    )
  }

  return (
    <form onSubmit={onConfirm} className="flex flex-col gap-4" data-testid="enrolment-panel">
      <Notice tone="info" title={t('signIn.enrolTitle')}>
        {t('signIn.enrolBody')}
      </Notice>
      <p className="text-xs text-ink-faint">{t('signIn.enrolNoQr')}</p>
      <div className="rounded border border-seam bg-panel-sunk p-3">
        <p className="text-xs font-medium text-ink-slate">{t('signIn.enrolSecretLabel')}</p>
        <p className="mt-1 break-all font-mono text-sm" dir="ltr" data-testid="enrol-secret">
          {secret}
        </p>
      </div>
      <div className="rounded border border-seam bg-panel-sunk p-3">
        <p className="text-xs font-medium text-ink-slate">{t('signIn.enrolLinkLabel')}</p>
        <a
          className="mt-1 block break-all font-mono text-xs text-petrol underline"
          href={otpauthUri}
          dir="ltr"
          data-testid="enrol-otpauth"
        >
          {otpauthUri}
        </a>
      </div>
      {error ? (
        <Notice tone="warning" title={t('signIn.errorTitle')}>
          {error}
        </Notice>
      ) : null}
      <Field
        id="enrol-code"
        label={t('signIn.oneTimeCode')}
        name="totp_code"
        inputMode="numeric"
        autoComplete="one-time-code"
        mono
        value={code}
        onChange={(e) => setCode(e.target.value)}
        disabled={pending}
      />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={pending || code.trim().length < 6}>
          {pending ? t('signIn.enrolConfirming') : t('signIn.enrolConfirm')}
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
