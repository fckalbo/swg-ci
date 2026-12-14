/**
 * @param {{ url?: string, base?: string, bindDn?: string, password?: string }} form
 */
export function buildLdapTestRequest(form) {
  return {
    connection_url: String(form?.url ?? '').trim(),
    users_dn: String(form?.base ?? '').trim(),
    bind_dn: String(form?.bindDn ?? '').trim(),
    bind_password: form?.password ?? '',
  }
}

/** @param {{ configured?: boolean } | null | undefined} federation */
export function ldapShowsWizardTestForm(federation) {
  return federation?.configured !== true
}
