import { execSync } from 'node:child_process'
import { prepareFirefoxPilotProfile } from './user-proxy-env'
import { resolveSidecarBaseUrl } from './sidecar-url'

const REDIS_CONTAINERS = ['swg-project-redis-master-1', 'swg-project-redis-1']

/** Drop login rate-limit counters so repeated E2E runs do not hit HTTP 429. */
function clearLoginRateLimits(): void {
  for (const container of REDIS_CONTAINERS) {
    try {
      execSync(
        `docker exec ${container} redis-cli --scan --pattern 'login_attempts:*' 2>/dev/null | while read k; do docker exec ${container} redis-cli DEL "$k"; done`,
        { stdio: 'ignore' },
      )
      execSync(
        `docker exec ${container} redis-cli --scan --pattern 'swg:edge_snapshot:build:*' 2>/dev/null | while read k; do docker exec ${container} redis-cli DEL "$k"; done`,
        { stdio: 'ignore' },
      )
    } catch {
      // optional in dev — HA stack may use only one Redis container
    }
  }
}

/** Probe sidecar before tests; browser auth runs in auth.setup.ts after webServer starts. */
export default async function globalSetup(): Promise<void> {
  await resolveSidecarBaseUrl()
  clearLoginRateLimits()
  if (process.env.E2E_USER_PROXY === '1') {
    prepareFirefoxPilotProfile()
  }
}
