/**
 * Plain-language health summaries for admin operators (non-SRE audience).
 */

import { legacyRbiHealthComponentId, legacyRbiUnreachableMetricKey } from '@/shared/lib/rbiLegacyIds.js'

/** @typedef {'ok' | 'warn' | 'bad' | 'idle' | 'off'} HealthTone */

/**
 * @param {HealthTone} tone
 */
export function toneClasses(tone) {
  switch (tone) {
    case 'ok':
      return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
    case 'warn':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200'
    case 'bad':
      return 'border-destructive/50 bg-destructive/10 text-destructive'
    case 'off':
      return 'border-border bg-muted/50 text-muted-foreground'
    default:
      return 'border-border bg-card text-foreground'
  }
}

/**
 * @param {{ components?: { status?: string }[] } | undefined} data
 */
export function summarizeSystemHealth(data) {
  const components = data?.components ?? []
  const healthy = components.filter((c) => c.status === 'healthy').length
  const unhealthy = components.filter(
    (c) => c.status === 'unhealthy' || c.status === 'proxy_down',
  ).length
  const notConfigured = components.filter(
    (c) => c.status === 'not_configured' || c.status === 'not_in_edition',
  ).length
  const total = components.length
  let tone = /** @type {HealthTone} */ ('idle')
  let headline = 'Checking services…'
  let detail = 'Waiting for probe results.'

  if (total > 0) {
    if (unhealthy === 0) {
      // Optional / edition-absent sensors are honesty — not a warn/red estate.
      tone = 'ok'
      headline =
        notConfigured > 0
          ? 'Core path reachable — optional sensors idle'
          : 'All core services are reachable'
      detail =
        notConfigured > 0
          ? `${healthy} healthy · ${notConfigured} not in this edition or not configured (does not fail /ready).`
          : `${healthy} of ${total} components responded healthy on the last check.`
    } else if (unhealthy <= 2) {
      tone = 'warn'
      headline = 'Some services need attention'
      detail = `${unhealthy} of ${total} components failed the last health check. Open Service status below for names.`
    } else {
      tone = 'bad'
      headline = 'Multiple services are down'
      detail = `${unhealthy} of ${total} components are unhealthy. User traffic or policy updates may be affected.`
    }
  }

  return { healthy, unhealthy, notConfigured, total, tone, headline, detail }
}

/**
 * @param {Record<string, unknown> | undefined} rt
 */
export function summarizeRuntimeErrors(rt) {
  const unhandled = rt?.swg_unhandled_errors_total
  let unhandledSum = 0
  if (unhandled && typeof unhandled === 'object') {
    unhandledSum = Object.values(unhandled).reduce((a, v) => a + Number(v || 0), 0)
  }
  const redisErr = Number(rt?.swg_redis_errors_total ?? 0)
  const tritonTimeout = Number(rt?.swg_triton_timeout_total ?? 0)
  const rbiUnreachable = Number(rt?.[legacyRbiUnreachableMetricKey()] ?? 0)
  const classifyCount = Number(rt?.classify_request_histogram_count ?? 0)
  const errorTotal = unhandledSum + redisErr + tritonTimeout + rbiUnreachable

  let tone = /** @type {HealthTone} */ ('ok')
  let headline = 'No error counters raised'
  if (errorTotal > 0) {
    tone = tritonTimeout > 0 || unhandledSum > 0 ? 'warn' : 'warn'
    headline = `${Math.round(errorTotal)} error events recorded`
  }
  if (classifyCount === 0) {
    tone = tone === 'ok' ? 'idle' : tone
    headline =
      errorTotal > 0
        ? `${headline} · No classification traffic yet`
        : 'No URL classification traffic yet'
  }

  const parts = []
  if (classifyCount > 0) parts.push(`${Math.round(classifyCount).toLocaleString()} URLs checked (lifetime counter on this sidecar)`)
  else parts.push('Send test traffic (Test URL or browse through the proxy) to populate charts')
  if (redisErr > 0) parts.push(`${Math.round(redisErr)} Redis errors`)
  if (tritonTimeout > 0) parts.push(`${Math.round(tritonTimeout)} AI engine timeouts (fail-open may apply)`)
  if (rbiUnreachable > 0) parts.push(`${Math.round(rbiUnreachable)} isolated-browser (RBI) unreachable events`)
  if (unhandledSum > 0) parts.push(`${Math.round(unhandledSum)} unhandled internal errors`)

  return {
    tone,
    headline,
    detail: parts.join(' · '),
    classifyCount,
    errorTotal,
  }
}

/**
 * @param {Record<string, unknown> | undefined} ops
 */
export function summarizeOperations(ops) {
  /** @type {{ title: string, status: string, tone: HealthTone, hint?: string }[]} */
  const items = []

  const tf = ops?.threat_feed
  if (tf?.error) {
    items.push({ title: 'Threat intelligence feed', status: 'Unavailable', tone: 'bad', hint: String(tf.error) })
  } else if (tf?.enabled) {
    const latest = tf.latest_ingestion
    items.push({
      title: 'Threat intelligence feed',
      status: latest ? 'Running — last update received' : 'Enabled — waiting for first import',
      tone: latest ? 'ok' : 'idle',
      hint: latest?.source ? `Source: ${latest.source}` : undefined,
    })
  } else {
    items.push({ title: 'Threat intelligence feed', status: 'Disabled', tone: 'off', hint: 'Optional for pilot' })
  }

  const oh = ops?.offline_heavy
  if (oh?.error) {
    items.push({ title: 'Deep content scan queue', status: 'Unavailable', tone: 'bad' })
  } else {
    const dlq = Number(oh?.dlq_depth ?? 0)
    const pending = Number(oh?.pending ?? 0)
    const depth = Number(oh?.stream_depth ?? 0)
    let tone = /** @type {HealthTone} */ ('ok')
    let status = 'Idle — nothing waiting'
    if (dlq > 0) {
      tone = 'warn'
      status = `${dlq} failed job(s) in dead-letter queue`
    } else if (pending > 0 || depth > 0) {
      tone = 'idle'
      status = `${depth} queued · ${pending} in progress`
    }
    items.push({ title: 'Deep content scan queue', status, tone })
  }

  const learner = ops?.learner
  if (learner) {
    const pending = Number(learner.suggested_pending_count ?? 0)
    const dry = learner.dry_run === true
    items.push({
      title: 'Policy learner',
      status: dry
        ? `Review mode — ${pending} suggested wildcard(s) pending`
        : `Active — ${pending} suggestion(s) pending`,
      tone: pending > 0 ? 'warn' : 'ok',
      hint: dry ? 'Approvals still required in Wildcards / Appeals' : undefined,
    })
  }

  const leader = ops?.background_leader
  if (leader) {
    const holder = leader.lock_holder
    items.push({
      title: 'Scheduled background jobs',
      status: holder
        ? `Running on ${holder}`
        : 'No leader elected (jobs may be paused)',
      tone: holder ? 'ok' : 'warn',
      hint: leader.this_worker_is_leader
        ? 'This console’s sidecar is the leader'
        : 'Another sidecar instance holds the lock',
    })
  }

  const siem = ops?.siem
  if (siem) {
    items.push({
      title: 'SIEM webhook',
      status: siem.webhook_configured ? 'Configured' : 'Not configured',
      tone: siem.webhook_configured ? 'ok' : 'off',
      hint: 'Optional — forwards security events to your SOC',
    })
  }

  const inf = ops?.inference
  if (inf) {
    const used = Number(inf.gpu_slots_in_use ?? 0)
    const max = Number(inf.gpu_max_concurrent_heavy ?? 0)
    items.push({
      title: 'AI inference engine',
      status: max > 0 ? `${used} of ${max} heavy-analysis slots in use` : 'Ready',
      tone: 'ok',
    })
  }

  const redis = ops?.redis_storage
  const mongo = ops?.mongodb_storage
  if (redis?.used_memory_human) {
    items.push({
      title: 'Policy cache (Redis)',
      status: `In use — ${redis.used_memory_human}`,
      tone: 'ok',
      hint: redis.keys_approx != null ? `~${redis.keys_approx} keys` : undefined,
    })
  }
  if (mongo?.objects != null) {
    items.push({
      title: 'Database (MongoDB)',
      status: `${Number(mongo.objects).toLocaleString()} records stored`,
      tone: 'ok',
      hint: mongo.collections != null ? `${mongo.collections} collections` : undefined,
    })
  }

  return items
}

/**
 * Plain service list (founder pack doc 20 §6 fix 3): technical components rolled up into the
 * services an admin recognises. Order = what matters most to users browsing.
 * @type {{ id: string, label: string, hint: string, ids: (string | RegExp)[] }[]}
 */
export const SERVICE_GROUPS = [
  { id: 'web', label: 'Web filtering', hint: 'Every website visit goes through this', ids: ['haproxy', 'proxy', 'envoy_a', 'envoy_b', /^sidecar_/] },
  { id: 'ai', label: 'AI checks for unknown websites', hint: 'Classifies sites that are on no list', ids: ['triton', 'milvus'] },
  {
    id: 'rbi',
    label: 'Remote browser',
    hint: "Opens risky sites safely ('open safely')",
    ids: ['goblin', 'rbi', legacyRbiHealthComponentId()],
  },
  { id: 'data', label: 'Database & cache', hint: 'Policies, cases, settings', ids: ['mongodb', 'redis'] },
  { id: 'login', label: 'Admin login & directory', hint: 'Sign-in to this console, AD / LDAP', ids: ['keycloak', 'kerberos', 'directory'] },
  { id: 'files', label: 'File scanning', hint: 'Known-bad downloads', ids: ['clamav'] },
  { id: 'dns', label: 'DNS blocking', hint: 'Blocks bad domains at lookup time', ids: ['blocky'] },
  { id: 'dlp', label: 'Data leak checks', hint: 'Flags secret files leaving', ids: ['dlp_engine', 'dlp_worker'] },
  { id: 'alerts', label: 'Alerts & monitoring', hint: 'Sends alerts, keeps charts and logs', ids: ['prometheus', 'alertmanager', 'loki', 'grafana'] },
  { id: 'certs', label: 'Certificates', hint: 'Renews the inspection certificate', ids: ['cert_rotator'] },
  { id: 'agent', label: 'Appliance agent', hint: 'Network and SSH settings on the box', ids: ['host_agent'] },
  { id: 'addons', label: 'Optional add-ons', hint: 'Mail pack, url.vet, policy engine, app access', ids: ['rspamd', 'urlvet', 'opa', 'pomerium', 'optional_sensors'] },
]

/** @param {string} id @param {(string | RegExp)[]} ids */
function matches(id, ids) {
  return ids.some((m) => (typeof m === 'string' ? m === id : m.test(id)))
}

/**
 * @param {{ components?: { id?: string, name?: string, status?: string }[] } | undefined} data
 * @returns {{ id: string, label: string, hint: string, tone: HealthTone, state: string, parts: { name: string, status: string }[] }[]}
 */
export function summarizeServices(data) {
  const components = data?.components ?? []
  const used = new Set()
  const rows = []
  const groups = [...SERVICE_GROUPS, { id: 'other', label: 'Other', hint: '', ids: [/.*/] }]
  for (const g of groups) {
    const parts = components.filter((c, i) => !used.has(i) && matches(String(c.id || ''), g.ids))
    components.forEach((c, i) => {
      if (parts.includes(c)) used.add(i)
    })
    if (!parts.length) continue
    const on = parts.filter((p) => p.status !== 'not_configured' && p.status !== 'not_in_edition')
    const down = on.filter((p) => p.status === 'unhealthy' || p.status === 'proxy_down')
    let tone = /** @type {HealthTone} */ ('ok')
    let state = 'Working'
    if (!on.length) {
      tone = 'off'
      state = 'Off'
    } else if (!down.length && on.some((p) => p.status === 'starting')) {
      // Not answering yet, inside its start window (single sign-on just switched on).
      tone = 'idle'
      state = 'Starting'
    } else if (down.length === on.length) {
      tone = 'bad'
      state = 'Down'
    } else if (down.length) {
      tone = 'warn'
      // Redundant services keep working with one copy down.
      state = on.length > 1 ? 'Working, reduced redundancy' : 'Needs attention'
    }
    rows.push({
      id: g.id,
      label: g.label,
      hint: g.hint,
      tone,
      state,
      parts: parts.map((p) => ({ name: String(p.name || p.id), status: String(p.status || '') })),
    })
  }
  return rows
}
