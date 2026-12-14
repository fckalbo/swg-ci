import fs from 'node:fs'
import { execSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { APIRequestContext, BrowserContext, Page } from '@playwright/test'
import { expect } from '@playwright/test'

export type RoleTokens = {
  auditor: string
  policy_editor: string
  admin: string
}

export function repoRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
}

function readDotenvValue(key: string): string {
  const fromEnv = (process.env[key] || '').trim()
  if (fromEnv) return fromEnv
  const envPath = path.join(repoRoot(), '.env')
  if (!fs.existsSync(envPath)) return ''
  for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    if (trimmed.slice(0, eq).trim() === key) return trimmed.slice(eq + 1).trim()
  }
  return ''
}

/** Clear Redis login rate-limit counters after repeated E2E form logins. */
export function clearLoginRateLimits(): void {
  const redisPass = readDotenvValue('REDIS_PASSWORD')
  const auth = redisPass ? `-a ${JSON.stringify(redisPass)}` : ''
  for (const container of ['swg-project-redis-master-1', 'swg-project-redis-1']) {
    try {
      execSync(
        `docker exec ${container} redis-cli ${auth} --scan --pattern 'login_attempts:*' 2>/dev/null | while read k; do docker exec ${container} redis-cli ${auth} DEL "$k"; done`,
        { stdio: 'ignore', shell: '/bin/bash' },
      )
    } catch {
      /* optional in dev */
    }
  }
}

export function loadTokens(): RoleTokens {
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

export function adminCredentials(): { username: string; password: string } {
  return {
    username: (process.env.E2E_ADMIN_USER || 'admin').trim(),
    password: (process.env.E2E_ADMIN_PASSWORD || 'CHANGE_ME_LAB_PASSWORD').trim(),
  }
}

/** Establish BFF session cookie against the UI origin (Vite proxy → sidecar). */
export async function loginViaSession(
  request: APIRequestContext,
  context: BrowserContext,
  baseURL: string,
): Promise<void> {
  const { username, password } = adminCredentials()
  const res = await request.post(`${baseURL}/api/auth/login`, {
    data: { username, password },
  })
  expect(res.ok(), `login failed: ${res.status()} ${await res.text()}`).toBeTruthy()
  const state = await request.storageState()
  await context.addCookies(state.cookies)
}

export async function loginPage(page: Page, baseURL: string): Promise<void> {
  const { username, password } = adminCredentials()
  await page.goto(`${baseURL}/login`)
  await page.locator('#swg-user').fill(username)
  await page.locator('#swg-pass').fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.waitForURL((url) => !url.pathname.endsWith('/login'), { timeout: 20_000 })
}

const MONGO_CONTAINERS = [
  'swg-project-mongodb-1',
  'swg-project-mongo-rs-0-1',
  'swg-project-mongo-rs-1-1',
  'swg-project-mongo-rs-2-1',
]

function mongoAuthEnv(): { user: string; pass: string } {
  return {
    user: readDotenvValue('MONGODB_ROOT_USER'),
    pass: readDotenvValue('MONGODB_ROOT_PASSWORD'),
  }
}

function runningMongoContainers(): string[] {
  try {
    const raw = execSync('docker ps --format {{.Names}}', { encoding: 'utf8' })
    const names = new Set(raw.split('\n').map((n) => n.trim()).filter(Boolean))
    return MONGO_CONTAINERS.filter((c) => names.has(c))
  } catch {
    return MONGO_CONTAINERS
  }
}

/** Seed a disposable classify row for delete-flow verification. */
export function seedTrafficLog(): { id: string; user_id: string; client_ip: string; destination: string } {
  const suffix = Date.now()
  const userId = `e2e-browser-${suffix}`
  const clientIp = '203.0.113.77'
  const destination = `e2e-delete-${suffix}.example`
  const script = `const r=db.requests.insertOne({timestamp:new Date(),user_id:'${userId}',client_ip:'${clientIp}',url:'https://${destination}/path',verdict:'block',final_score:0.91,tenant_id:'global'}); print(JSON.stringify({id:r.insertedId.toString(),user_id:'${userId}',client_ip:'${clientIp}',destination:'${destination}'}));`
  const { user, pass } = mongoAuthEnv()
  const authArgs =
    user && pass
      ? `-u ${JSON.stringify(user)} -p ${JSON.stringify(pass)} --authenticationDatabase admin`
      : ''
  let lastErr: unknown
  for (const container of runningMongoContainers()) {
    try {
      const raw = execSync(
        `docker exec ${container} mongosh --quiet ${authArgs} swg --eval ${JSON.stringify(script)}`,
        { encoding: 'utf8' },
      )
      const line = raw
        .trim()
        .split('\n')
        .filter(Boolean)
        .pop()
      if (!line) throw new Error('seedTrafficLog: empty mongosh output')
      return JSON.parse(line) as { id: string; user_id: string; client_ip: string; destination: string }
    } catch (err) {
      lastErr = err
    }
  }
  throw new Error(`seedTrafficLog failed on all mongo containers: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`)
}
