import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

// W9-2 (docs/design/w9-2-metrics-export.md §2.2): a customer Prometheus reads /federate on the
// management TLS listener only, behind auth_request to the sidecar metrics-token check.
// The token never travels in clear: no /federate on any :8080 server.

const here = dirname(fileURLToPath(import.meta.url))
const read = (name) => readFileSync(join(here, '../../../', name), 'utf8')

/** Drop comments so a commented-out directive never counts. */
const stripComments = (text) =>
  text
    .split('\n')
    .map((l) => l.split('#')[0])
    .join('\n')

/** Top-level `server { ... }` blocks with their body. */
function serverBlocks(text) {
  const out = []
  const re = /(^|\n)server\s*\{/g
  let m
  while ((m = re.exec(text))) {
    let depth = 1
    let i = re.lastIndex
    while (depth && i < text.length) {
      if (text[i] === '{') depth += 1
      else if (text[i] === '}') depth -= 1
      i += 1
    }
    out.push(text.slice(re.lastIndex, i - 1))
    re.lastIndex = i
  }
  return out
}

/** `location <header> { body }` at one level of nesting, header normalised. */
function locations(body) {
  const out = {}
  const re = /location\s+((?:[=~^*]+\s+)?\S+)\s*\{/g
  let m
  while ((m = re.exec(body))) {
    let depth = 1
    let i = re.lastIndex
    while (depth && i < body.length) {
      if (body[i] === '{') depth += 1
      else if (body[i] === '}') depth -= 1
      i += 1
    }
    out[m[1].split(/\s+/).join(' ')] = body.slice(re.lastIndex, i - 1)
  }
  return out
}

const directives = (body) =>
  body
    .split('\n')
    .map((l) => l.trim().split(/\s+/).join(' '))
    .filter(Boolean)

const template = stripComments(read('nginx.https.conf.template'))
const servers = serverBlocks(template)
const tls = servers.find((s) => /\blisten\s+8443\s+ssl\b/.test(s))
const plain = servers.filter((s) => /\blisten\s+8080\b/.test(s))

describe('W9-2 /federate on the management TLS listener only', () => {
  it('the template has one TLS server and one :8080 server', () => {
    expect(tls).toBeTruthy()
    expect(plain).toHaveLength(1)
  })

  it('the TLS server has /federate behind auth_request to an internal check', () => {
    const locs = locations(tls)
    const federate = locs['= /federate']
    expect(federate, 'no "location = /federate" in the 8443 ssl server').toBeTruthy()
    const fed = directives(federate)
    const auth = fed.find((d) => d.startsWith('auth_request '))
    expect(auth, 'no auth_request in /federate').toBeTruthy()
    const checkPath = auth.replace(/^auth_request\s+/, '').replace(/;$/, '')
    // GET only; the customer token is cleared before Prometheus; upstream is Prometheus /federate.
    expect(fed.some((d) => /^limit_except GET\b/.test(d))).toBe(true)
    expect(fed).toContain('proxy_set_header Authorization "";')
    expect(fed.some((d) => /^proxy_pass \$prometheus_upstream\/federate\?/.test(d))).toBe(true)

    const check = locs[`= ${checkPath}`]
    expect(check, `no "location = ${checkPath}"`).toBeTruthy()
    const chk = directives(check)
    expect(chk).toContain('internal;')
    expect(chk.some((d) => /^proxy_pass \$sidecar_upstream\/metrics-export\/federate-check;$/.test(d))).toBe(true)
    expect(chk).toContain('proxy_pass_request_body off;')
    // W9-2 R5 item 2: nginx does not send the client's Authorization to an auth subrequest on its
    // own; without this line every pull is a 401 (the live probe is Lab G).
    expect(chk).toContain('proxy_set_header Authorization $http_authorization;')
  })

  it('never skips upstream verification or sends the token on', () => {
    expect(template).not.toMatch(/insecure_skip_verify|proxy_ssl_verify\s+off/)
  })

  it('no :8080 server in the template has /federate', () => {
    for (const s of plain) {
      expect(s).not.toMatch(/\/federate\b/)
      expect(s).not.toMatch(/\$prometheus_upstream/)
    }
  })

  it.each(['nginx.prod.conf', 'nginx.oss.conf'])('%s (plain http :8080) has no /federate', (name) => {
    const text = stripComments(read(name))
    expect(text).not.toMatch(/\/federate\b/)
    expect(text).not.toMatch(/prometheus/i)
  })
})

// W9-2 ruling R1 (Q6): /federate is rate limited per address: 1 r/s, burst 5, refused with 429.
describe('W9-2 /federate rate limit', () => {
  /** The template outside every server block: the http context of conf.d/default.conf. */
  const httpContext = () => {
    let rest = template
    for (const s of servers) rest = rest.replace(s, '')
    return directives(rest)
  }

  it('declares one per-address zone at 1 r/s in the http context', () => {
    const zones = httpContext().filter((d) => d.startsWith('limit_req_zone '))
    expect(zones).toHaveLength(1)
    expect(zones[0]).toMatch(/^limit_req_zone \$binary_remote_addr zone=\w+:\d+[km] rate=1r\/s;$/)
  })

  it('/federate uses that zone with burst 5 and answers 429', () => {
    const zone = (httpContext().find((d) => d.startsWith('limit_req_zone ')) || '').match(/zone=(\w+):/)
    expect(zone, 'no limit_req_zone').toBeTruthy()
    const fed = directives(locations(tls)['= /federate'] || '')
    expect(fed.some((d) => new RegExp(`^limit_req zone=${zone[1]} burst=5( nodelay)?;$`).test(d))).toBe(true)
    expect(fed).toContain('limit_req_status 429;')
  })

  it('no other location is limited by the federate zone', () => {
    const zone = (httpContext().find((d) => d.startsWith('limit_req_zone ')) || '').match(/zone=(\w+):/)
    expect(zone, 'no limit_req_zone').toBeTruthy()
    for (const [header, body] of Object.entries(locations(tls))) {
      if (header === '= /federate') continue
      expect(body).not.toContain(`zone=${zone[1]}`)
    }
  })
})

// W9-2 ruling R2 (item 3): /federate fails closed. auth_request turns a check that is down (502/503/
// 504 from the sidecar) into a 500; a 401/403 stays as is. No error_page in scope of /federate may
// turn any of them into a 2xx: not "=200", not a bare "=" (status of the page served), and the
// /federate and check locations hold no error_page at all.
describe('W9-2 /federate fails closed', () => {
  const AUTH_CODES = ['401', '403', '500', '502', '503', '504']
  /** The TLS server's own directives (outside every location): inherited by /federate. */
  const serverLevel = () => {
    let rest = tls || ''
    for (const body of Object.values(locations(rest))) rest = rest.replace(body, '')
    return directives(rest)
  }
  const turnsIntoSuccess = (d) => {
    const parts = d.replace(/;$/, '').split(' ').slice(1)
    const codes = parts.filter((p) => /^\d{3}$/.test(p))
    const target = parts.filter((p) => !/^\d{3}$/.test(p))
    if (!codes.some((c) => AUTH_CODES.includes(c))) return false
    // "=" alone or "=2xx": the reply takes the page's status (2xx for a static page or a named location).
    return target.some((p) => p === '=' || /^=2\d\d$/.test(p))
  }

  it('/federate and its check hold no error_page', () => {
    const locs = locations(tls || '')
    const federate = locs['= /federate']
    expect(federate, 'no "location = /federate" in the 8443 ssl server').toBeTruthy()
    const auth = directives(federate).find((d) => d.startsWith('auth_request '))
    const check = locs[`= ${(auth || '').replace(/^auth_request\s+/, '').replace(/;$/, '')}`]
    expect(check, 'no auth_request check location').toBeTruthy()
    for (const body of [federate, check]) {
      expect(directives(body).filter((d) => d.startsWith('error_page '))).toEqual([])
      expect(body).not.toMatch(/proxy_intercept_errors\s+on/)
    }
  })

  it('no server-level error_page turns an auth failure into a 2xx', () => {
    expect(locations(tls || '')['= /federate'], 'no "location = /federate"').toBeTruthy()
    const bad = serverLevel().filter((d) => d.startsWith('error_page ') && turnsIntoSuccess(d))
    expect(bad).toEqual([])
  })
})

// W9-2 ruling R2 (item 5): no Admin UI log line holds a bearer token or a session cookie.
describe('W9-2 Admin UI logs hold no credential', () => {
  it.each(['nginx.https.conf.template', 'nginx.prod.conf', 'nginx.oss.conf'])('%s', (name) => {
    const text = stripComments(read(name))
    const formats = text.match(/log_format[^;]*;/g) || []
    for (const f of formats) expect(f).not.toMatch(/\$http_authorization|\$http_cookie|\$cookie_/i)
    // R5 item 2 (ruling-implied, flagged for CTO): the one allowed use is the forward to the federate
    // check (pinned above); anywhere else, $http_authorization stays forbidden.
    const forward = 'proxy_set_header Authorization $http_authorization;'
    const rest = name === 'nginx.https.conf.template' ? text.replace(forward, '') : text
    expect(text.split(forward).length - 1).toBeLessThanOrEqual(1)
    expect(rest).not.toMatch(/\$http_authorization/i)
  })

  it('the entrypoint adds no log_format', () => {
    expect(stripComments(read('docker-entrypoint.sh'))).not.toMatch(/log_format|\$http_authorization/)
  })
})
