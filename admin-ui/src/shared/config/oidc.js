import { InMemoryWebStorage, WebStorageStateStore } from 'oidc-client-ts'

function _envFlagDisabled(value) {
  const s = String(value ?? '')
    .trim()
    .toLowerCase()
  return s === 'false' || s === '0' || s === 'no' || s === 'off'
}

/** When true, Keycloak / OIDC UI is hidden (use manual login against the sidecar). */
const oidcExplicitlyDisabled = _envFlagDisabled(import.meta.env.VITE_OIDC_ENABLED)

function _resolveClientId() {
  if (oidcExplicitlyDisabled) return ''
  const v = import.meta.env.VITE_OIDC_CLIENT_ID
  if (v === undefined || v === null) return 'admin-ui'
  return String(v).trim()
}

const defaultClientId = _resolveClientId()
const defaultScope = import.meta.env.VITE_OIDC_SCOPE || 'openid profile email'

/** Baked :8090 issuer fallback removed (W2-L): empty authority means IdP not ready. */

const REALM_WELL_KNOWN = '/realms/ai-swg/.well-known/openid-configuration'

/**
 * @param {unknown} j
 * @returns {string | null} normalized issuer URL
 */
function issuerFromDiscoveryDoc(j) {
  if (!j || typeof j !== 'object') return null
  const issuer = typeof j.issuer === 'string' ? j.issuer.trim().replace(/\/$/, '') : ''
  if (!issuer || !issuer.includes('/realms/')) return null
  const hasToken = typeof j.token_endpoint === 'string'
  const hasAuth = typeof j.authorization_endpoint === 'string'
  if (!hasToken && !hasAuth) return null
  return issuer
}

/** Latest discovery doc for {@link buildOidcUserManagerSettings} (avoids browser CORS to :8080/:8090). */
let lastOidcDiscoveryCache = { authority: '', document: null }

/** Host switch from GET /api/auth/sign-in-options. null until loaded; false disables all OIDC probes. */
let runtimeSsoEnabled = null


/**
 * If `authority` points at local Keycloak on 8080 or 8090, return that host port for Vite `__oidc_probe`.
 * @param {string} authorityUrl
 * @returns {8080 | 8090 | null}
 */
function localhostKeycloakProbePort(authorityUrl) {
  try {
    const u = new URL(authorityUrl)
    if (u.hostname !== 'localhost' && u.hostname !== '127.0.0.1') return null
    const p = u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80
    if (p === 8080 || p === 8090) return /** @type {8080 | 8090} */ (p)
    return null
  } catch {
    return null
  }
}

function authorityStringsMatch(a, b) {
  return String(a || '').replace(/\/$/, '') === String(b || '').replace(/\/$/, '')
}

/**
 * @param {string} url
 * @returns {Promise<{ issuer: string, document: Record<string, unknown> } | null>}
 */
async function fetchDiscoveryDocument(url) {
  const ctrl = new AbortController()
  const t = setTimeout(() => ctrl.abort(), 2500)
  try {
    const r = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal })
    if (!r.ok) return null
    const ct = (r.headers.get('content-type') || '').toLowerCase()
    if (!ct.includes('application/json')) return null
    const j = await r.json()
    const issuer = issuerFromDiscoveryDoc(j)
    if (!issuer) return null
    return { issuer, document: j }
  } catch {
    return null
  } finally {
    clearTimeout(t)
  }
}

/**
 * Browser `fetch(http://localhost:8080/...)` from the Vite origin hits **CORS** (8080 is often Envoy on the
 * root stack, or Keycloak without SPA web origins). Use only same-origin **`/__oidc_probe/:port`** here.
 */
function useLocalhostViteSpa() {
  if (typeof window === 'undefined') return false
  const h = window.location.hostname
  return h === 'localhost' || h === '127.0.0.1'
}

/** Runtime override written by the appliance nginx entrypoint (`/config.json`). */
let runtimeOidcAuthorityOverride = null

/** Vitest helper — reset module-level OIDC discovery state between cases. */
export function resetOidcRuntimeConfigForTests() {
  runtimeOidcAuthorityOverride = null
  lastOidcDiscoveryCache = { authority: '', document: null }
  runtimeSsoEnabled = null
}

/** Apply host SSO flag from the sidecar (W2-L). When false, no /realms/ probes and no :8090 fallback. */
export function setRuntimeSsoEnabled(enabled) {
  runtimeSsoEnabled = enabled === true
  if (!runtimeSsoEnabled) {
    lastOidcDiscoveryCache = { authority: '', document: null }
  }
}

export function getRuntimeSsoEnabled() {
  return runtimeSsoEnabled
}

/** Load SWG_SSO_ENABLED from the sidecar. Returns the payload (or a safe off default). */
export async function loadSignInOptions() {
  if (typeof window === 'undefined') {
    runtimeSsoEnabled = false
    return { sso_enabled: false, oidc_configured: false }
  }
  try {
    const response = await fetch('/api/auth/sign-in-options', { method: 'GET', cache: 'no-store' })
    if (!response.ok) {
      // Fail closed for SSO UI: local sign-in still works.
      runtimeSsoEnabled = false
      return { sso_enabled: false, oidc_configured: false }
    }
    const payload = await response.json()
    const on = Boolean(payload && payload.sso_enabled)
    runtimeSsoEnabled = on
    return {
      sso_enabled: on,
      sso_unknown: Boolean(payload && payload.sso_unknown),
      oidc_configured: Boolean(payload && payload.oidc_configured),
      host_setting: payload && payload.host_setting,
      change_via: payload && payload.change_via,
      restart_impact: payload && payload.restart_impact,
    }
  } catch {
    runtimeSsoEnabled = false
    return { sso_enabled: false, oidc_configured: false }
  }
}

/** Empty `VITE_OIDC_AUTHORITY` means **auto** (same-origin `/realms/ai-swg` and `/config.json`). */
export function sameOriginOidcAuthority() {
  if (typeof window === 'undefined') return ''
  return `${window.location.origin}/realms/ai-swg`
}

/** @returns {Promise<void>} */
export async function loadRuntimeOidcConfig() {
  if (typeof window === 'undefined') return
  try {
    const response = await fetch('/config.json', { method: 'GET', cache: 'no-store' })
    if (!response.ok) return
    const payload = await response.json()
    const auth =
      payload && typeof payload.oidcAuthority === 'string' ? payload.oidcAuthority.trim() : ''
    if (auth) {
      runtimeOidcAuthorityOverride = auth.replace(/\/$/, '')
    }
  } catch {
    /* optional on http dev builds */
  }
}

/**
 * Discovery: `/config.json` override, same-origin `/realms/ai-swg`, explicit `VITE_OIDC_AUTHORITY`,
 * else probe Keycloak via Vite **`/__oidc_probe/:port`** on localhost (8090 before 8080).
 * @returns {Promise<string>}
 */
export async function resolveOidcAuthority() {
  if (!OIDC_ENABLED || runtimeSsoEnabled === false) {
    lastOidcDiscoveryCache = { authority: '', document: null }
    return ''
  }
  await loadRuntimeOidcConfig()
  if (runtimeOidcAuthorityOverride) {
    const wellKnown = `${runtimeOidcAuthorityOverride}/.well-known/openid-configuration`
    const discovered = await fetchDiscoveryDocument(wellKnown)
    if (discovered) {
      lastOidcDiscoveryCache = { authority: discovered.issuer, document: discovered.document }
      return discovered.issuer
    }
  }
  if (!useLocalhostViteSpa()) {
    const sameOriginUrl = `${window.location.origin}${REALM_WELL_KNOWN}`
    const discovered = await fetchDiscoveryDocument(sameOriginUrl)
    if (discovered) {
      lastOidcDiscoveryCache = { authority: discovered.issuer, document: discovered.document }
      return discovered.issuer
    }
  }
  if (authorityMode === 'explicit') {
    const auth = String(import.meta.env.VITE_OIDC_AUTHORITY).trim()
    lastOidcDiscoveryCache = { authority: '', document: null }
    if (useLocalhostViteSpa()) {
      const p = localhostKeycloakProbePort(auth)
      // Legacy .env often used :8080 for Keycloak; unified compose exposes Keycloak on host **8090** only.
      // Try 8090 first whenever authority is localhost + 8080 or 8090 so we never hit Envoy/HAProxy for discovery.
      const portsToTry =
        p === 8080 ? [8090, 8080] : p === 8090 ? [8090] : p !== null ? [p] : []
      for (const port of portsToTry) {
        const proxied = `${window.location.origin}/__oidc_probe/${port}${REALM_WELL_KNOWN}`
        const d = await fetchDiscoveryDocument(proxied)
        if (d) {
          lastOidcDiscoveryCache = { authority: d.issuer, document: d.document }
          return d.issuer
        }
      }
      // Discovery failed — never return an unconfirmed baked authority (W2-L).
      return ''
    }
    // Explicit non-localhost: still require a successful discovery document.
    const wellKnown = `${auth.replace(/\/$/, '')}/.well-known/openid-configuration`
    const discovered = await fetchDiscoveryDocument(wellKnown)
    if (discovered) {
      lastOidcDiscoveryCache = { authority: discovered.issuer, document: discovered.document }
      return discovered.issuer
    }
    return ''
  }
  lastOidcDiscoveryCache = { authority: '', document: null }
  // Always try 8090 before 8080: unified compose maps Keycloak to host 8080→container only via 8090;
  // 8080 is often Envoy (single) or HAProxy (HA) and returns non-JSON for /.well-known.
  const ports = [8090, 8080]
  for (const port of ports) {
    if (useLocalhostViteSpa()) {
      const proxied = `${window.location.origin}/__oidc_probe/${port}${REALM_WELL_KNOWN}`
      const d = await fetchDiscoveryDocument(proxied)
      if (d) {
        lastOidcDiscoveryCache = { authority: d.issuer, document: d.document }
        return d.issuer
      }
      continue
    }
    const probeHost =
      typeof window !== 'undefined' &&
      window.location.hostname &&
      window.location.hostname !== 'localhost' &&
      window.location.hostname !== '127.0.0.1'
        ? window.location.hostname
        : 'localhost'
    const direct = `http://${probeHost}:${port}${REALM_WELL_KNOWN}`
    const d = await fetchDiscoveryDocument(direct)
    if (d) {
      lastOidcDiscoveryCache = { authority: d.issuer, document: d.document }
      return d.issuer
    }
  }
  // No baked fallback: empty means the identity service is not ready yet (W2-L).
  return ''
}

function computeOidcAuthorityMode() {
  if (oidcExplicitlyDisabled) return 'disabled'
  if (!defaultClientId) return 'disabled'
  const v = import.meta.env.VITE_OIDC_AUTHORITY
  if (v === undefined || v === null) return 'auto'
  if (!String(v).trim()) return 'auto'
  return 'explicit'
}

const authorityMode = computeOidcAuthorityMode()

/** True when OIDC sign-in is allowed (Keycloak path); false for password-only or explicit empty authority. */
export const OIDC_ENABLED = authorityMode === 'auto' || authorityMode === 'explicit'

/**
 * Initial `resolvedAuthority` for React state: `null` means auto-probe still running.
 * @returns {{ authority: string | null }}
 */
export function getInitialOidcAuthorityState() {
  if (!OIDC_ENABLED) return { authority: '' }
  if (authorityMode === 'explicit') {
    const auth = String(import.meta.env.VITE_OIDC_AUTHORITY).trim()
    // Defer creating UserManager until resolveOidcAuthority() loads metadata via same-origin
    // `__oidc_probe` — otherwise oidc-client-ts GETs localhost:8080 from :5173 → CORS (Envoy or no ACAO).
    if (useLocalhostViteSpa() && localhostKeycloakProbePort(auth) !== null) {
      return { authority: null }
    }
    return { authority: auth }
  }
  return { authority: null }
}

/**
 * Build OIDC settings using the **current** browser origin.
 * Module-level `redirect_uri` frozen at import time breaks token exchange when the app is
 * opened as `http://127.0.0.1:5173` but the bundle first evaluated `localhost` (or vice versa):
 * Keycloak then returns `invalid_grant` / "Code not valid".
 * @param {string} authority — resolved issuer (e.g. after {@link resolveOidcAuthority})
 */
export function buildOidcUserManagerSettings(authority) {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173'
  const redirect =
    (import.meta.env.VITE_OIDC_REDIRECT_URI && String(import.meta.env.VITE_OIDC_REDIRECT_URI).trim()) ||
    `${origin}/callback`
  const postLogout =
    (import.meta.env.VITE_OIDC_POST_LOGOUT_REDIRECT_URI &&
      String(import.meta.env.VITE_OIDC_POST_LOGOUT_REDIRECT_URI).trim()) ||
    `${origin}/login`
  const settings = {
    authority,
    client_id: defaultClientId,
    redirect_uri: redirect,
    post_logout_redirect_uri: postLogout,
    response_type: 'code',
    scope: defaultScope,
    // W2-E F-081: the access token is exchanged once for the HttpOnly session cookie
    // (POST /api/auth/sso-session) and dropped. Keep the OIDC user in memory only (never
    // sessionStorage) and do not renew it: the console session has its own lifetime.
    automaticSilentRenew: false,
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    // Keycloak (and some proxies) can respond to /userinfo with text/plain on errors;
    // oidc-client-ts rejects non-JSON. ID token + access token carry profile/roles for our app.
    loadUserInfo: false,
  }
  const probePort = localhostKeycloakProbePort(authority)
  if (
    useLocalhostViteSpa() &&
    probePort !== null &&
    !(lastOidcDiscoveryCache.document && authorityStringsMatch(lastOidcDiscoveryCache.authority, authority))
  ) {
    // Force OpenID discovery over same-origin Vite proxy (never GET localhost:8080 from :5173 → CORS / Envoy).
    settings.metadataUrl = `${origin}/__oidc_probe/${probePort}${REALM_WELL_KNOWN}`
  }
  if (
    lastOidcDiscoveryCache.document &&
    authorityStringsMatch(lastOidcDiscoveryCache.authority, authority)
  ) {
    // Avoid a second browser fetch to `authority/.well-known/...` (CORS from :5173 → :8080/:8090).
    settings.metadata = lastOidcDiscoveryCache.document
  }
  return settings
}
