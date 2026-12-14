const SERVICE_USER = /^(envoy-wasm|anonymous|unattributed)$/i
const SERVICE_HINT = /(?:-cls|-probe|-classify|-classifier)$/i

function isServiceUser(value) {
  const raw = String(value || '').trim()
  if (!raw) return true
  if (raw.includes('\\')) return false
  return SERVICE_USER.test(raw) || SERVICE_HINT.test(raw) || /probe/i.test(raw)
}

/** Operator Source cell: address always shown; "(no user)" when identity is unknown. */
export function formatTrafficSource(row) {
  if (row?.source_label) return row.source_label
  const host = String(row?.source_hostname || '').trim()
  const ip = String(row?.client_ip || '').trim()
  let user = String(row?.os_user || '').trim()
  if (user && host && !user.includes('\\')) {
    user = `${host}\\${user}`
  }
  if (!user) {
    user = String(row?.user_id || row?.user || '').trim()
  }
  if (isServiceUser(user)) {
    user = ''
  }
  const parts = []
  if (host) parts.push(host)
  if (ip) parts.push(ip)
  if (user && user !== host) parts.push(user)
  else if (ip || host) parts.push('(no user)')
  if (!parts.length) return '(no user)'
  return parts.join(' · ')
}

/** Traffic table User column: HOST\account, never envoy-wasm / probe subs. */
export function formatTrafficUser(row) {
  const host = String(row?.source_hostname || '').trim()
  const osUser = String(row?.os_user || '').trim()
  if (osUser && osUser.includes('\\')) return osUser
  if (host && osUser) return `${host}\\${osUser}`
  if (osUser) return osUser
  const uid = String(row?.user_id || row?.user || '').trim()
  if (isServiceUser(uid)) {
    const ip = String(row?.client_ip || '').trim()
    return ip ? `${ip} (no user)` : '(no user)'
  }
  return uid || '(no user)'
}
