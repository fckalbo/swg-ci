/** Derive Keycloak LDAP fields from the simple Active Directory form. */

export function domainToDc(domain) {
  return String(domain || '')
    .trim()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean)
    .map((part) => `DC=${part}`)
    .join(',')
}

export function parseDomainFromDn(dn) {
  const parts = [...String(dn || '').matchAll(/DC=([^,]+)/gi)].map((m) => m[1])
  return parts.join('.')
}

function hostFromUrl(url) {
  const raw = String(url || '').trim()
  if (!raw) return ''
  try {
    const u = new URL(raw.includes('://') ? raw : `ldap://${raw}`)
    if (u.port && u.port !== '389') return `${u.hostname}:${u.port}`
    return u.hostname
  } catch {
    return raw.replace(/^ldaps?:\/\//i, '').replace(/\/$/, '').replace(/:389$/, '')
  }
}

function adminFromBind(bindDn) {
  const raw = String(bindDn || '').trim()
  if (!raw) return ''
  if (raw.includes('\\')) return raw.split('\\').pop() || raw
  if (raw.includes('@') && !raw.includes('=')) return raw.split('@')[0]
  const cn = raw.match(/CN=([^,]+)/i)
  return cn ? cn[1] : raw
}

/**
 * @param {{ domain: string, adminUser: string, dcHost?: string }} input
 */
export function deriveAdLdap({ domain, adminUser, dcHost }) {
  const d = String(domain || '').trim().replace(/\.$/, '')
  const dc = domainToDc(d)
  const admin = String(adminUser || '').trim()
  let bindDn = admin
  if (admin && dc && !admin.includes('=') && !admin.includes('@')) {
    const sam = admin.includes('\\') ? admin.split('\\').pop() : admin
    bindDn = `CN=${sam},CN=Users,${dc}`
  }
  const host = String(dcHost || d).trim()
  let connectionUrl = host
  if (host && !/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    const needsPort = !/]:\d+$/.test(host) && !/:\d+$/.test(host)
    connectionUrl = `ldap://${host}${needsPort ? ':389' : ''}`
  }
  return {
    connection_url: connectionUrl,
    bind_dn: bindDn,
    users_dn: dc,
    user_object_class: 'user',
    username_ldap_attribute: 'sAMAccountName',
    use_start_tls: false,
  }
}

/**
 * @param {{ connection_url?: string, bind_dn?: string, users_dn?: string }} data
 */
export function parseAdLdap(data) {
  const users = data?.users_dn || ''
  const bind = data?.bind_dn || ''
  return {
    domain: parseDomainFromDn(users || bind),
    adminUser: adminFromBind(bind),
    dcHost: hostFromUrl(data?.connection_url || ''),
  }
}

/**
 * Default groups search base for console role mapping (F4): the domain root above the users DN (its
 * trailing DC= parts), else the users DN. Same rule as the appliance (default_groups_dn), which needs no
 * directory read for it.
 * @param {string} usersDn
 */
export function defaultGroupsDn(usersDn) {
  const parts = String(usersDn || '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
  const dcs = []
  for (let i = parts.length - 1; i >= 0 && /^DC=/i.test(parts[i]); i -= 1) dcs.unshift(parts[i])
  return dcs.length ? dcs.join(',') : String(usersDn || '').trim()
}
