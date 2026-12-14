import axios from 'axios'
import { API_BASE_URL } from '../config/index.js'

/**
 * All dashboard and admin traffic goes to the sidecar / BFF — never Prometheus.
 * Dev: Vite `server.proxy` maps `/api` → `http://localhost:8000`.
 * Local login uses HttpOnly session cookies; OIDC still sends Bearer tokens.
 */
let getAccessToken = () => ''
let authMode = 'none'
let onUnauthorized = null

/**
 * Configure auth mode and optional Bearer token resolver (OIDC only).
 * @param {{ getToken?: () => string, mode?: 'none' | 'session' | 'bearer' }} opts
 */
export function configureApiAuth(opts) {
  if (opts && typeof opts === 'object') {
    if (typeof opts.getToken === 'function') {
      getAccessToken = opts.getToken
    }
    if (opts.mode === 'session' || opts.mode === 'bearer' || opts.mode === 'none') {
      authMode = opts.mode
    }
  } else if (typeof opts === 'function') {
    getAccessToken = opts
  }
}

/**
 * Register handler for 401 responses (e.g. clear session and send user to login). AuthProvider sets this.
 * @param {(() => void) | null} handler
 */
export function configureApiUnauthorized(handler) {
  onUnauthorized = typeof handler === 'function' ? handler : null
}

/** Shared Axios client for authenticated sidecar `/api` and `/admin` routes. */
export const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 30_000,
  withCredentials: true,
})

/** Cookie-only probe — bypasses 401 interceptor to avoid logout recursion. */
const sessionProbe = axios.create({
  baseURL: API_BASE_URL,
  timeout: 5_000,
  withCredentials: true,
})

let pendingLogoutTimer = null

function scheduleUnauthorizedLogout() {
  if (pendingLogoutTimer) {
    window.clearTimeout(pendingLogoutTimer)
  }
  pendingLogoutTimer = window.setTimeout(() => {
    pendingLogoutTimer = null
    void (async () => {
      if (typeof onUnauthorized !== 'function') return
      try {
        const res = await sessionProbe.get('/admin/auth-check')
        if (res.status >= 200 && res.status < 300) return
      } catch (err) {
        const status = err?.response?.status
        if (status === 401 || status === 403) {
          onUnauthorized()
        }
      }
    })()
  }, 300)
}

api.interceptors.request.use((config) => {
  if (authMode === 'bearer') {
    const raw = getAccessToken()
    if (raw) {
      const v = raw.startsWith('Bearer ') ? raw : `Bearer ${raw}`
      config.headers.Authorization = v
    }
  } else if (config.headers?.Authorization) {
    delete config.headers.Authorization
  }
  config.withCredentials = true
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    const status = err?.response?.status
    if (status === 401 && typeof onUnauthorized === 'function') {
      const path = typeof window !== 'undefined' ? window.location.pathname || '' : ''
      const url = String(err?.config?.url || '')
      const method = String(err?.config?.method || '').toLowerCase()
      const isAuthCheck = url.includes('/admin/auth-check') && method === 'get'
      const isPrefsSave = url.includes('/api/user/preferences') && method === 'put'
      // Auth-check is a session probe (AuthProvider handles failures). Never wipe the BFF
      // cookie on probe 401 — especially right after login when parallel dashboard queries
      // can briefly race ahead of the HttpOnly cookie being attached.
      if (path !== '/login' && path !== '/callback' && !isAuthCheck && !isPrefsSave) {
        scheduleUnauthorizedLogout()
      }
    }
    return Promise.reject(err)
  },
)
