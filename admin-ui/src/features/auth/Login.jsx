import { useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { SignInLayout } from '@/features/people/sign-in/SignInLayout.jsx'
import { EnrolmentPanel } from './EnrolmentPanel.jsx'
import { ForcedPasswordChangeForm } from './ForcedPasswordChangeForm.jsx'
import { OneTimeCodeField } from './OneTimeCodeField.jsx'
import { classifyAuthError, formatRetryAfter } from './parseAuthError.js'
import { safeReturnPath } from './safeReturnPath.js'
import { passwordLoginRequest } from './signInApi.js'
import { brokerSignInButton, getBrokerSignInState } from './brokerSignIn.js'

/**
 * Sign-in: enterprise SSO first, then local appliance account.
 * Steps: password → one-time/recovery code → first enrolment → forced password change.
 * Codes, secrets and enrolment tokens live in component state only.
 */
export default function LoginFeature() {
  const { t } = useTranslation(['people', 'translation'])
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams] = useSearchParams()
  const {
    applySessionLogin,
    isAuthenticated,
    hydrated,
    beginOidcLogin,
    oidcEnabled,
    identityStarting,
    identityFailed,
    hostSsoEnabled,
    ssoUnknown,
    signOut,
    user,
  } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [step, setStep] = useState(/** @type {'password' | 'code' | 'enrol' | 'forced'} */ ('password'))
  const [codeMode, setCodeMode] = useState(/** @type {'totp' | 'recovery'} */ ('totp'))
  const [code, setCode] = useState('')
  const [enrollmentToken, setEnrollmentToken] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  // W9-4: the company identity provider, when enabled and applied (public state, no secret).
  const [broker, setBroker] = useState(/** @type {ReturnType<typeof brokerSignInButton>} */ (null))

  const fromState = location.state?.from
  const rawNext = searchParams.get('next')
  let decodedNext = ''
  if (typeof rawNext === 'string' && rawNext) {
    try {
      decodedNext = decodeURIComponent(rawNext)
    } catch {
      decodedNext = ''
    }
  }
  const from = decodedNext
    ? safeReturnPath(decodedNext)
    : safeReturnPath(fromState?.pathname || '/', fromState?.search || '', fromState?.hash || '')
  const sessionEnded = searchParams.get('session') === 'ended' || location.state?.sessionEnded

  const managementHint = useMemo(() => {
    if (typeof window === 'undefined') return ''
    return window.location.origin
  }, [])

  useEffect(() => {
    const oidcMsg = location.state?.oidcCallbackError
    if (oidcMsg) {
      setError(String(oidcMsg))
      navigate('/login', { replace: true, state: {} })
    }
  }, [location.state, navigate])

  useEffect(() => {
    if (!oidcEnabled) {
      setBroker(null)
      return undefined
    }
    let live = true
    getBrokerSignInState()
      .then((state) => {
        if (live) setBroker(brokerSignInButton(state))
      })
      .catch(() => {
        if (live) setBroker(null)
      })
    return () => {
      live = false
    }
  }, [oidcEnabled])

  useEffect(() => {
    if (!hydrated || !isAuthenticated) return
    if (user && Array.isArray(user.roles) && user.roles.length === 0) return
    navigate(from, { replace: true })
  }, [hydrated, isAuthenticated, from, navigate, user])

  const noRole = hydrated && isAuthenticated && user && Array.isArray(user.roles) && user.roles.length === 0

  function finishSession(data) {
    if (data?.session && data?.user) {
      applySessionLogin(data)
      // Clear sensitive local state before leaving.
      setPassword('')
      setCode('')
      setEnrollmentToken('')
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(() => navigate(from, { replace: true }))
      })
      return true
    }
    return false
  }

  function mapError(err) {
    const c = classifyAuthError(err)
    if (c.kind === 'totp_required') {
      setStep('code')
      setError('')
      return
    }
    if (c.kind === 'totp_enrollment_required' && c.enrollmentToken) {
      setEnrollmentToken(c.enrollmentToken)
      setStep('enrol')
      setError('')
      return
    }
    if (c.kind === 'password_change_required') {
      setStep('forced')
      setError('')
      return
    }
    if (c.kind === 'throttled') {
      const wait = formatRetryAfter(c.retryAfterSeconds)
      setError(wait ? t('signIn.throttledWait', { wait }) : c.detail)
      return
    }
    if (c.kind === 'second_step_unavailable') {
      setError(c.detail || t('signIn.secondStepUnavailable'))
      return
    }
    if (c.kind === 'account_store_unavailable') {
      setError(c.detail || t('signIn.accountStoreUnavailable'))
      return
    }
    if (c.kind === 'invalid_code') {
      // LABA-14: the server says when its clock is not synchronised (a right code then fails).
      setError(c.clockNotSynchronised ? t('signIn.invalidCodeClock') : t('signIn.invalidCode'))
      return
    }
    if (c.kind === 'locked') {
      setError(c.detail || t('signIn.accountLocked'))
      return
    }
    setError(c.detail || t('signIn.failed'))
  }

  async function onSubmit(e) {
    e.preventDefault()
    setError('')
    const u = username.trim()
    const p = password
    if (!u || !p) {
      setError(t('auth.credentialsRequired'))
      return
    }
    setPending(true)
    try {
      const body = { username: u, password: p }
      if (step === 'code') {
        if (codeMode === 'recovery') body.recovery_code = code.trim()
        else body.totp_code = code.trim()
      }
      const data = await passwordLoginRequest(body)
      if (finishSession(data)) return
      if (data?.access_token) {
        setError(t('signIn.legacyTokenDisabled'))
        return
      }
      setError(t('signIn.missingSession'))
    } catch (err) {
      mapError(err)
    } finally {
      setPending(false)
    }
  }

  async function onOidcSignIn(authorize) {
    setError('')
    try {
      try {
        window.sessionStorage.setItem('swg_return_to', from || '/')
      } catch {
        /* private window */
      }
      await (authorize ? beginOidcLogin(authorize) : beginOidcLogin())
    } catch (err) {
      setError(err?.message || t('signIn.oidcRedirectFailed'))
    }
  }

  function resetToPassword() {
    setStep('password')
    setCode('')
    setCodeMode('totp')
    setEnrollmentToken('')
    setError('')
  }

  const card = (body) => (
    <section className="rounded-lg border border-seam bg-panel p-6 shadow-[var(--shadow-panel)]">{body}</section>
  )

  if (noRole) {
    return (
      <SignInLayout
        title={t('signIn.noRoleTitle')}
        subtitle={t('signIn.noRoleSubtitle')}
        footer={t('signIn.mgmtFooter', { url: managementHint })}
      >
        {card(
          <>
            <Notice tone="warning" title={t('signIn.noRoleTitle')}>
              {t('signIn.noRoleBody')}
            </Notice>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button type="button" variant="secondary" onClick={() => signOut?.()}>
                {t('signIn.signOut')}
              </Button>
            </div>
          </>,
        )}
      </SignInLayout>
    )
  }

  const title =
    step === 'enrol'
      ? t('signIn.enrolTitle')
      : step === 'forced'
        ? t('signIn.forcedPasswordTitle')
        : step === 'code'
          ? t('signIn.codeStepTitle')
          : t('signIn.heroTitle')

  return (
    <SignInLayout
      title={title}
      subtitle={step === 'password' ? t('signIn.subtitle') : undefined}
      footer={t('signIn.mgmtFooter', { url: managementHint })}
    >
      {card(
        <>
          {sessionEnded && step === 'password' ? (
            <Notice tone="info" title={t('signIn.sessionEndedTitle')}>
              {t('signIn.sessionEndedBody')}
            </Notice>
          ) : null}

          {step === 'enrol' && enrollmentToken ? (
            <EnrolmentPanel
              enrollmentToken={enrollmentToken}
              onSession={(data) => finishSession(data)}
              onCancel={resetToPassword}
            />
          ) : null}

          {step === 'forced' ? (
            <ForcedPasswordChangeForm
              username={username.trim()}
              onSession={(data) => finishSession(data)}
              onEnrolmentRequired={(tok) => {
                setEnrollmentToken(tok)
                setStep('enrol')
              }}
              onCancel={resetToPassword}
            />
          ) : null}

          {step === 'password' || step === 'code' ? (
            <>
              {step === 'password' && ssoUnknown ? (
                <Notice tone="warning" title={t('signIn.ssoUnknownTitle')}>
                  {t('signIn.ssoUnknownBody')}
                </Notice>
              ) : null}

              {step === 'password' && identityStarting ? (
                <div data-testid="identity-starting">
                  {/* LABA-09: it may be starting, or stopped: say "not answering", not "starting". */}
                  <Notice tone="info" title={t('signIn.identityNotAnsweringTitle')}>
                    {t('signIn.identityNotAnsweringBody')}
                  </Notice>
                </div>
              ) : null}

              {step === 'password' && identityFailed ? (
                <div data-testid="identity-failed">
                  <Notice tone="warning" title={t('signIn.identityFailedTitle')}>
                    {t('signIn.identityFailedBody')}
                  </Notice>
                </div>
              ) : null}

              {step === 'password' && oidcEnabled && broker ? (
                <>
                  <Button
                    type="button"
                    className="mt-4 w-full"
                    data-testid="broker-sign-in"
                    onClick={() => onOidcSignIn(broker.authorize)}
                    disabled={pending}
                  >
                    {/* signIn.broker* strings live in people.json (en-US, fr-FR, ar-SA). */}
                    {t('signIn.brokerButton', { name: broker.label, defaultValue: 'Sign in with {{name}}' })}
                  </Button>
                  {!broker.reachable ? (
                    <p className="mt-2 text-center text-xs text-ink-faint" data-testid="broker-unreached">
                      {t('signIn.brokerUnreached', {
                        name: broker.label,
                        defaultValue:
                          'The last check could not reach {{name}}. If it fails, sign in with your appliance account below.',
                      })}
                    </p>
                  ) : null}
                </>
              ) : null}

              {step === 'password' && oidcEnabled ? (
                <Button
                  type="button"
                  variant={broker ? 'secondary' : 'primary'}
                  className="mt-4 w-full"
                  onClick={() => onOidcSignIn()}
                  disabled={pending}
                >
                  {t('signIn.ssoFirst')}
                </Button>
              ) : null}

              {step === 'password' && oidcEnabled ? (
                <p className="my-4 text-center text-xs text-ink-faint">{t('signIn.orLocalDivider')}</p>
              ) : null}

              {step === 'password' && hostSsoEnabled === false ? (
                <p className="mt-2 text-center text-xs text-ink-faint" data-testid="local-only-signin">
                  {t('signIn.localOnlyHint')}
                </p>
              ) : null}

              <form onSubmit={onSubmit} className="flex flex-col gap-4" data-testid="login-form">
                {error ? (
                  <Notice tone="warning" title={t('signIn.errorTitle')}>
                    {error}
                  </Notice>
                ) : null}
                <Field
                  id="swg-user"
                  label={t('auth.username')}
                  name="username"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={pending || step === 'code'}
                />
                <Field
                  id="swg-pass"
                  label={t('auth.password')}
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={pending || step === 'code'}
                />
                {step === 'code' ? (
                  <>
                    <Notice tone="info" title={t('signIn.codeStepTitle')}>
                      {t('signIn.recoveryCodesMenuHint')}
                    </Notice>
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
                  </>
                ) : null}
                <Button
                  type="submit"
                  variant={oidcEnabled && step === 'password' ? 'secondary' : 'primary'}
                  className="w-full"
                  disabled={pending}
                >
                  {pending ? t('auth.signingIn') : step === 'code' ? t('signIn.verifyCode') : t('signIn.localButton')}
                </Button>
                {step === 'code' ? (
                  <Button type="button" variant="secondary" className="w-full" disabled={pending} onClick={resetToPassword}>
                    {t('signIn.backToPassword')}
                  </Button>
                ) : null}
              </form>
            </>
          ) : null}
        </>,
      )}
    </SignInLayout>
  )
}
