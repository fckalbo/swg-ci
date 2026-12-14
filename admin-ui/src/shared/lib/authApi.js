import axios from 'axios'
import { API_BASE_URL } from '../config/index.js'
import { api } from './api.js'

/** Login/logout use cookies; no Authorization header on these requests. */
const bare = axios.create({
  baseURL: API_BASE_URL,
  headers: { 'Content-Type': 'application/json' },
  timeout: 30_000,
  withCredentials: true,
})

/**
 * Local console login (HttpOnly session cookie set by sidecar BFF).
 * @param {{ username?: string, password?: string, existing_jwt?: string }} body
 * @returns {Promise<{ session?: boolean, user?: object, access_token?: string }>}
 */
export async function loginRequest(body) {
  const { data } = await bare.post('/api/auth/login', body)
  return data
}

/** End BFF session and clear HttpOnly cookie server-side. */
export async function logoutRequest() {
  const { data } = await api.post('/admin/logout')
  return data
}
