import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { UserManager } from 'oidc-client-ts'
import { api, configureApiAuth, configureApiUnauthorized } from '../shared/lib/api.js'
import { logoutRequest } from '../shared/lib/authApi.js'
import { brokerRedirectArgs } from '../features/auth/brokerSignIn.js'
import { decodeJwtPayload, rolesFromToken } from '../shared/lib/jwtDecode.js'
import {
  buildOidcUserManagerSettings,
  getInitialOidcAuthorityState,
  loadSignInOptions,
  OIDC_ENABLED,
  resolveOidcAuthority,
  setRuntimeSsoEnabled,
} from '../shared/config/oidc.js'
import { roleFlagsFromRoles } from './consoleRoles.js'

const AuthContext = createContext(null)

function userFromToken(token) {
  const payload = decodeJwtPayload(token)
  if (!payload) return null
  const sub = String(payload.sub || '').trim()
  if (!sub) return null
  return {
    id: sub,
    name: sub,
    username: sub,
    tenantId: String(payload.tenant_id || 'global'),
    roles: rolesFromToken(token),
  }
}

/** Console session user; SSO sessions (W2-E F-081) carry the IdP subject as id and a display name. */
function userFromSessionPayload(data) {
  if (!data?.authenticated) return null
  const username = String(data.username || '').trim()
  if (!username) return null
  const name = String(data.display_name || username)
  return {
    id: username,
    name,
    username: name,
    tenantId: String(data.tenant_id || 'global'),
    roles: Array.isArray(data.roles) ? data.roles : [],
    method: data.session_method === 'sso' ? 'sso' : 'local',
  }
}

export function AuthProvider({ children }) {
  const queryClient = useQueryClient()
  const [accessToken, setAccessTokenState] = useState('')
  const [sessionUser, setSessionUser] = useState(null)
  const [authSource, setAuthSource] = useState('')
  const [hydrated, setHydrated] = useState(false)
  // null = discovery in progress; '' = not ready / off; string = confirmed issuer only.
  const [resolvedAuthority, setResolvedAuthority] = useState(() =>
    OIDC_ENABLED ? null : getInitialOidcAuthorityState().authority,
  )
  const [hostSsoEnabled, setHostSsoEnabled] = useState(null)
  const [ssoUnknown, setSsoUnknown] = useState(false)
  const [ssoChangeVia, setSsoChangeVia] = useState('')
  const [ssoRestartImpact, setSsoRestartImpact] = useState('')
  const [identityFailed, setIdentityFailed] = useState(false)
  /** null = unknown (auth-check omitted the field); boolean when the server says. */
  const [secondStepEnrolled, setSecondStepEnrolled] = useState(null)
  const [mustAcknowledgeRecovery, setMustAcknowledgeRecovery] = useState(false)
  const oidcRef = useRef(null)
  const oidcMgrAuthorityRef = useRef(null)
  const ssoProbeStartedAtRef = useRef(0)

  useEffect(() => {
    if (!OIDC_ENABLED) {
      setHostSsoEnabled(false)
      setResolvedAuthority('')
      return
    }
    let cancelled = false
    let retryTimer = 0
    const FAIL_AFTER_MS = 3 * 60 * 1000
    const RETRY_MS = 30 * 1000

    async function probe() {
      const opts = await loadSignInOptions()
      if (cancelled) return
      setHostSsoEnabled(Boolean(opts.sso_enabled))
      setSsoUnknown(Boolean(opts.sso_unknown))
      setSsoChangeVia(String(opts.change_via || ''))
      setSsoRestartImpact(String(opts.restart_impact || ''))
      setRuntimeSsoEnabled(Boolean(opts.sso_enabled))
      if (!opts.sso_enabled) {
        setResolvedAuthority('')
        setIdentityFailed(false)
        return
      }
      if (!ssoProbeStartedAtRef.current) {
        ssoProbeStartedAtRef.current = Date.now()
      }
      const a = await resolveOidcAuthority()
      if (cancelled) return
      // Never keep a previous authority when discovery fails (W2-L re-review P2-C).
      const confirmed = a || ''
      setResolvedAuthority(confirmed)
      if (confirmed) {
        setIdentityFailed(false)
        return
      }
      const elapsed = Date.now() - ssoProbeStartedAtRef.current
      if (elapsed >= FAIL_AFTER_MS) {
        setIdentityFailed(true)
      }
      retryTimer = window.setTimeout(() => {
        void probe()
      }, RETRY_MS)
    }

    void probe()
    return () => {
      cancelled = true
      if (retryTimer) window.clearTimeout(retryTimer)
    }
  }, [])

  useLayoutEffect(() => {
    if (!OIDC_ENABLED) {
      oidcRef.current = null
      oidcMgrAuthorityRef.current = null
      return
    }
    if (resolvedAuthority === null) {
      return
    }
    if (resolvedAuthority === '') {
      oidcRef.current = null
      oidcMgrAuthorityRef.current = null
      return
    }
    if (oidcMgrAuthorityRef.current === resolvedAuthority && oidcRef.current) {
      return
    }
    const mgr = new UserManager(buildOidcUserManagerSettings(resolvedAuthority))
    oidcRef.current = mgr
    oidcMgrAuthorityRef.current = resolvedAuthority
    return () => {
      if (oidcRef.current === mgr) {
        oidcRef.current = null
        oidcMgrAuthorityRef.current = null
      }
    }
  }, [resolvedAuthority])

  useEffect(() => {
    let cancelled = false
    async function hydrate() {
      // Local BFF login already established sessionUser — skip OIDC re-probe that would clear it.
      if (authSource === 'session' && sessionUser?.username) {
        setHydrated(true)
        return
      }
      // The HttpOnly session cookie (local or SSO sign-in) is the only console credential.
      try {
        const { data } = await api.get('/admin/auth-check')
        if (cancelled) return
        const sessionUserPayload = userFromSessionPayload(data)
        if (sessionUserPayload) {
          setSessionUser(sessionUserPayload)
          setAccessTokenState('')
          setAuthSource('session')
          if (typeof data?.second_step_enrolled === 'boolean') {
            setSecondStepEnrolled(data.second_step_enrolled)
          } else if (typeof data?.totp_enrolled === 'boolean') {
            setSecondStepEnrolled(data.totp_enrolled)
          } else {
            setSecondStepEnrolled(null)
          }
          setMustAcknowledgeRecovery(Boolean(data?.must_acknowledge_recovery))
          setHydrated(true)
          return
        }
      } catch {
        if (cancelled) return
      }

      // W2-E F-081: an OIDC user left from an older build is not used as a bearer; drop it.
      if (oidcRef.current) {
        try {
          await oidcRef.current.removeUser()
        } catch {
          // nothing stored
        }
      }
      if (cancelled) return
      setSessionUser(null)
      setAccessTokenState('')
      setAuthSource('')
      setSecondStepEnrolled(null)
      setMustAcknowledgeRecovery(false)
      setHydrated(true)
    }
    hydrate()
    return () => {
      cancelled = true
    }
  }, [resolvedAuthority, authSource, sessionUser?.username])

  const setAccessToken = useCallback((token) => {
    const v = (token || '').trim()
    setSessionUser(null)
    setAuthSource(v ? 'bearer' : '')
    setAccessTokenState(v)
  }, [])

  const applySessionLogin = useCallback((payload) => {
    const user = payload?.user
    if (!user?.username) return
    setAccessTokenState('')
    setSessionUser({
      // Review P4-3: the id is the account key (SSO subject), as auth-check gives after a reload.
      id: String(user.user_id || user.username),
      name: String(user.username),
      username: String(user.username),
      tenantId: String(user.tenant_id || 'global'),
      roles: Array.isArray(user.roles) ? user.roles : [],
      method: user.method === 'sso' ? 'sso' : 'local',
    })
    setAuthSource('session')
    if (typeof payload?.second_step_enrolled === 'boolean') {
      setSecondStepEnrolled(payload.second_step_enrolled)
    } else if (typeof user?.second_step_enrolled === 'boolean') {
      setSecondStepEnrolled(user.second_step_enrolled)
    }
    setMustAcknowledgeRecovery(Boolean(payload?.must_acknowledge_recovery))
  }, [])

  const clearSessionOnUnauthorized = useCallback(() => {
    void (async () => {
      try {
        if (oidcRef.current) {
          await oidcRef.current.removeUser()
        }
      } catch {
        // ignore
      }
      try {
        await logoutRequest()
      } catch {
        // ignore
      }
      setSessionUser(null)
      setAuthSource('')
      setAccessTokenState('')
      setSecondStepEnrolled(null)
      setMustAcknowledgeRecovery(false)
      queryClient.clear()
      const p = typeof window !== 'undefined' ? window.location.pathname || '' : ''
      const search = typeof window !== 'undefined' ? window.location.search || '' : ''
      if (p && p !== '/login' && p !== '/callback') {
        // Preserve same-origin return-to across a full reload (F-193).
        const next = encodeURIComponent(`${p}${search}`)
        window.location.replace(`/login?next=${next}`)
      }
    })()
  }, [queryClient])

  useEffect(() => {
    // 'bearer' only for a token set by hand (setAccessToken); SSO sign-in uses the session cookie.
    const mode = authSource === 'bearer' ? 'bearer' : authSource === 'session' ? 'session' : 'none'
    configureApiAuth({
      getToken: () => accessToken,
      mode,
    })
  }, [accessToken, authSource])

  useEffect(() => {
    configureApiUnauthorized(clearSessionOnUnauthorized)
    return () => configureApiUnauthorized(null)
  }, [clearSessionOnUnauthorized])

  /**
   * Start the SSO redirect. W9-4: `authorize` (from GET /api/auth/broker-sign-in) makes it a
   * company sign-in: its kc_idp_hint and max_age go to Keycloak unchanged. A malformed one starts
   * nothing.
   */
  const beginOidcLogin = useCallback(async (authorize) => {
    if (!OIDC_ENABLED) throw new Error('OIDC is not enabled')
    const broker = authorize === undefined ? null : brokerRedirectArgs(authorize)
    if (authorize !== undefined && !broker) throw new Error('Company sign-in is not available')
    let authority = resolvedAuthority
    if (!authority) authority = await resolveOidcAuthority()
    if (!authority) throw new Error('OIDC authority not ready yet')
    const origin = window.location.origin
    const mgr = oidcRef.current ?? new UserManager(buildOidcUserManagerSettings(authority))
    oidcRef.current = mgr
    oidcMgrAuthorityRef.current = authority
    setResolvedAuthority((prev) => prev ?? authority)
    await mgr.signinRedirect({
      redirect_uri: `${origin}/callback`,
      ...(broker || {}),
    })
  }, [resolvedAuthority])

  /**
   * Finish the OIDC redirect and return `{ accessToken, refreshToken }` for the one-time exchange
   * (POST /api/auth/sso-session, Callback.jsx). Sets no auth state and keeps no token:
   * the OIDC user is removed from the (in-memory) store before returning.
   */
  const completeOidcCallback = useCallback(async () => {
    if (!OIDC_ENABLED) throw new Error('OIDC is not enabled')
    let authority = resolvedAuthority
    if (!authority) authority = await resolveOidcAuthority()
    if (!authority) throw new Error('OIDC authority not ready yet')
    const mgr = oidcRef.current ?? new UserManager(buildOidcUserManagerSettings(authority))
    oidcRef.current = mgr
    oidcMgrAuthorityRef.current = authority
    const oidcUserResult = await mgr.signinRedirectCallback(window.location.href)
    const accessToken = oidcUserResult?.access_token || ''
    const refreshToken = oidcUserResult?.refresh_token || ''
    try {
      await mgr.removeUser()
    } catch {
      // in-memory store only
    }
    setResolvedAuthority((prev) => prev ?? authority)
    if (!accessToken) throw new Error('OIDC sign-in returned no access token')
    return { accessToken, refreshToken }
  }, [resolvedAuthority])

  const signOut = useCallback(async () => {
    const ssoSession = sessionUser?.method === 'sso'
    try {
      await logoutRequest()
    } catch {
      // ignore
    }
      setSessionUser(null)
      setAuthSource('')
      setAccessTokenState('')
      setSecondStepEnrolled(null)
      setMustAcknowledgeRecovery(false)
      queryClient.clear()
      // SSO sign-in: also end the identity provider session (the console one is gone already).
      if (ssoSession && oidcRef.current) {
      try {
        const origin = typeof window !== 'undefined' ? window.location.origin : ''
        await oidcRef.current.signoutRedirect({
          post_logout_redirect_uri: origin ? `${origin}/login` : undefined,
        })
      } catch {
        // console session already ended
      }
    }
  }, [sessionUser?.method, queryClient])

  const user = useMemo(() => {
    if (sessionUser) return sessionUser
    return userFromToken(accessToken)
  }, [accessToken, sessionUser])

  const isAuthenticated = Boolean(user?.username)

  const roleFlags = useMemo(() => roleFlagsFromRoles(user?.roles), [user])
  const {
    isSuperadmin,
    isAdmin,
    isSocAnalyst,
    isHelpdesk,
    canPolicyEdit,
    canAuditRead,
    canSafeBrowserRead,
    canCaseAct,
    canSocRead,
    canHelpdesk,
  } = roleFlags

  const identityStarting =
    OIDC_ENABLED &&
    hostSsoEnabled === true &&
    !identityFailed &&
    (resolvedAuthority === null || resolvedAuthority === '')
  const oidcReady = OIDC_ENABLED && hostSsoEnabled === true && Boolean(resolvedAuthority)

  const value = useMemo(
    () => ({
      user,
      accessToken,
      setAccessToken,
      applySessionLogin,
      beginOidcLogin,
      completeOidcCallback,
      signOut,
      hydrated,
      isAuthenticated,
      isSuperadmin,
      isAdmin,
      isSocAnalyst,
      isHelpdesk,
      canPolicyEdit,
      canAuditRead,
      canSafeBrowserRead,
      canCaseAct,
      canSocRead,
      canHelpdesk,
      // SSO button only when host SSO is on and discovery succeeded.
      oidcEnabled: oidcReady,
      hostSsoEnabled,
      ssoUnknown,
      identityStarting,
      identityFailed,
      ssoChangeVia,
      ssoRestartImpact,
      authSource,
      secondStepEnrolled,
      mustAcknowledgeRecovery,
      setMustAcknowledgeRecovery,
      setSecondStepEnrolled,
    }),
    [
      user,
      accessToken,
      setAccessToken,
      applySessionLogin,
      beginOidcLogin,
      completeOidcCallback,
      signOut,
      hydrated,
      isAuthenticated,
      isSuperadmin,
      isAdmin,
      isSocAnalyst,
      isHelpdesk,
      canPolicyEdit,
      canAuditRead,
      canSafeBrowserRead,
      canCaseAct,
      canSocRead,
      canHelpdesk,
      authSource,
      oidcReady,
      hostSsoEnabled,
      ssoUnknown,
      identityStarting,
      identityFailed,
      ssoChangeVia,
      ssoRestartImpact,
      secondStepEnrolled,
      mustAcknowledgeRecovery,
    ],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider')
  }
  return ctx
}
