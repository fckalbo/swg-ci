/**
 * RBAC matrix against sidecar Admin API (HTTP only — no browser).
 *
 *   docker compose --profile single up -d sidecar   → :8000
 *   docker compose --profile ha up -d sidecar-a     → :8010
 *   npm run e2e    # auto-probes :8000 then :8010
 */
import { execSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { test, expect } from '@playwright/test'
import { resolveSidecarBaseUrl } from './sidecar-url'

type RoleTokens = {
  auditor: string
  policy_editor: string
  admin: string
}

function repoRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
}

function loadTokens(): RoleTokens {
  const root = repoRoot()
  const raw = execSync(`python3 "${root}/scripts/e2e_mint_admin_jwts.py"`, {
    encoding: 'utf8',
    env: {
      ...process.env,
      PYTHONPATH: root,
      DEV_MODE: 'true',
      JWT_PRIVATE_KEY_PATH: path.join(root, 'config/jwt/private.pem.example'),
      JWT_PUBLIC_KEY_PATH: path.join(root, 'config/jwt/public.pem.example'),
    },
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  return JSON.parse(raw) as RoleTokens
}

const tokens = loadTokens()
let apiBase = ''

test.beforeAll(async () => {
  apiBase = await resolveSidecarBaseUrl()
})

test.describe('Admin API RBAC matrix', () => {
  test('auditor has read-only admin access (auth-check)', async ({ request }) => {
    const res = await request.get(`${apiBase}/admin/auth-check`, {
      headers: { Authorization: `Bearer ${tokens.auditor}` },
    })
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.authenticated).toBe(true)
    expect(body.roles).toContain('auditor')
  })

  test('auditor is rejected from edge-policy rebuild (403)', async ({ request }) => {
    const res = await request.post(`${apiBase}/admin/edge-policy/rebuild`, {
      headers: { Authorization: `Bearer ${tokens.auditor}` },
    })
    expect(res.status()).toBe(403)
    const body = await res.json()
    expect(String(body.detail || '')).toMatch(/insufficient|permission/i)
  })

  test('policy_editor can queue edge-policy rebuild', async ({ request }) => {
    const res = await request.post(`${apiBase}/admin/edge-policy/rebuild`, {
      headers: { Authorization: `Bearer ${tokens.policy_editor}` },
    })
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(['queued', 'done']).toContain(body.status)
  })

  test('tenant header spoofing is forbidden', async ({ request }) => {
    const res = await request.get(`${apiBase}/admin/edge-policy/status`, {
      headers: {
        Authorization: `Bearer ${tokens.auditor}`,
        'X-Tenant-Id': 'other-tenant',
      },
    })
    expect(res.status()).toBe(403)
  })
})
