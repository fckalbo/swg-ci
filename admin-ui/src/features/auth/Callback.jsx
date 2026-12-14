import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { State } from '@/components/ksar/State.jsx'
import { SignInLayout } from '@/features/people/sign-in/SignInLayout.jsx'
import { safeReturnPath } from './safeReturnPath.js'
import { ssoSessionRequest } from './signInApi.js'

const RETURN_TO_KEY = 'swg_return_to'

/**
 * Key for deduping OIDC callback handling under React StrictMode (dev double-mount).
 * Without this, signinRedirectCallback runs twice: the first call consumes the auth
 * code; the second gets Keycloak "invalid_grant" / "Code not valid".
 */
const CALLBACK_URL_SESSION_KEY = 'swg_oidc_callback_in_progress'
/** Token exchange + navigation must finish within this window or we send the user back to login. */
const CALLBACK_TIMEOUT_MS = 60_000

/**
 * OIDC redirect callback: exchanges the auth code once, then the access token once for the
 * HttpOnly session cookie (W2-E F-081), and continues like a local sign-in. No bearer token is kept.
 */
export default function CallbackFeature() {
  const navigate = useNavigate()
  const { t } = useTranslation('people')
  const { completeOidcCallback, applySessionLogin, oidcEnabled, hostSsoEnabled } = useAuth()

  useEffect(() => {
    const href = typeof window !== 'undefined' ? window.location.href : ''
    const hasCode = typeof window !== 'undefined' && window.location.search.includes('code=')

    if (!hasCode) {
      navigate('/login', { replace: true })
      return
    }

    // Wait until host SSO is on and discovery has confirmed an authority (W2-L).
    if (hostSsoEnabled !== true || !oidcEnabled) {
      return
    }

    const inProgress = sessionStorage.getItem(CALLBACK_URL_SESSION_KEY)
    if (inProgress === href) {
      // StrictMode remount (or duplicate effect): first invocation owns this URL.
      return
    }
    sessionStorage.setItem(CALLBACK_URL_SESSION_KEY, href)

    const tid = window.setTimeout(() => {
      sessionStorage.removeItem(CALLBACK_URL_SESSION_KEY)
      navigate('/login', {
        replace: true,
        state: {
          oidcCallbackError: t('signIn.callbackTimeout'),
        },
      })
    }, CALLBACK_TIMEOUT_MS)

    completeOidcCallback()
      .then(({ accessToken, refreshToken }) => ssoSessionRequest(accessToken, refreshToken))
      .then((payload) => {
        if (!payload?.session || !payload?.user) {
          throw new Error(t('signIn.missingSession'))
        }
        applySessionLogin(payload)
        window.clearTimeout(tid)
        sessionStorage.removeItem(CALLBACK_URL_SESSION_KEY)
        let returnTo = '/'
        try {
          returnTo = safeReturnPath(sessionStorage.getItem(RETURN_TO_KEY) || '/')
          sessionStorage.removeItem(RETURN_TO_KEY)
        } catch {
          returnTo = '/'
        }
        // Always navigate on success. React 18 StrictMode runs effect cleanup before this
        // promise resolves; a previous "mounted" guard skipped navigation and left users stuck here.
        navigate(returnTo, { replace: true })
      })
      .catch((err) => {
        window.clearTimeout(tid)
        sessionStorage.removeItem(CALLBACK_URL_SESSION_KEY)
        try {
          sessionStorage.removeItem(RETURN_TO_KEY)
        } catch {
          /* ignore */
        }
        const detail = err?.response?.data?.detail
        const msg = (typeof detail === 'string' && detail) || err?.message || t('signIn.callbackFailed')
        console.error('[OIDC callback]', err?.response?.status || err?.message)
        navigate('/login', {
          replace: true,
          state: { oidcCallbackError: msg },
        })
      })
    return () => {
      window.clearTimeout(tid)
    }
  }, [completeOidcCallback, applySessionLogin, navigate, t, oidcEnabled, hostSsoEnabled])

  return (
    <SignInLayout title={t('signIn.callbackTitle')} subtitle={t('signIn.callbackSubtitle')}>
      <State kind="skeleton" title={t('signIn.callbackWorking')} />
    </SignInLayout>
  )
}
