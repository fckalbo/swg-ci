import { describe, expect, it } from 'vitest'
import { brokerRedirectArgs, brokerSignInButton } from './brokerSignIn.js'

// W9-4 §4.1 (ruling R2d): the sidecar is the one owner of kc_idp_hint and max_age
// (`authorize` on GET /api/auth/broker-sign-in). The console passes them to signinRedirect
// unchanged and adds nothing; a malformed `authorize` starts no brokered sign-in (no max_age = no cap).

describe('brokerRedirectArgs', () => {
  it('passes kc_idp_hint and max_age through unchanged', () => {
    expect(brokerRedirectArgs({ kc_idp_hint: 'corp-idp', max_age: 3600 })).toEqual({
      extraQueryParams: { kc_idp_hint: 'corp-idp' },
      max_age: 3600,
    })
    expect(brokerRedirectArgs({ kc_idp_hint: 'acme', max_age: 300 })).toEqual({
      extraQueryParams: { kc_idp_hint: 'acme' },
      max_age: 300,
    })
  })

  it('carries nothing else, whatever the answer adds', () => {
    const args = brokerRedirectArgs({ kc_idp_hint: 'corp-idp', max_age: 3600, prompt: 'none', scope: 'x' })
    expect(Object.keys(args).sort()).toEqual(['extraQueryParams', 'max_age'])
    expect(Object.keys(args.extraQueryParams)).toEqual(['kc_idp_hint'])
  })

  it.each([
    [null],
    [undefined],
    [{}],
    [{ kc_idp_hint: 'corp-idp' }],
    [{ max_age: 3600 }],
    [{ kc_idp_hint: '', max_age: 3600 }],
    [{ kc_idp_hint: 'Corp IdP', max_age: 3600 }],
    [{ kc_idp_hint: 'corp-idp', max_age: 0 }],
    [{ kc_idp_hint: 'corp-idp', max_age: '3600' }],
    [{ kc_idp_hint: 'corp-idp', max_age: 1.5 }],
    [{ kc_idp_hint: 'corp-idp', max_age: -1 }],
  ])('refuses a malformed authorize %j', (authorize) => {
    expect(brokerRedirectArgs(authorize)).toBeNull()
  })
})

describe('brokerSignInButton', () => {
  const on = {
    enabled: true,
    display_name: 'Corp',
    alias: 'corp-idp',
    reachable: true,
    authorize: { kc_idp_hint: 'corp-idp', max_age: 3600 },
  }

  it('shows the provider when enabled with a usable authorize', () => {
    expect(brokerSignInButton(on)).toEqual({ label: 'Corp', authorize: on.authorize, reachable: true })
  })

  it('falls back to the alias for the label and reports an unreached provider', () => {
    expect(brokerSignInButton({ ...on, display_name: '', reachable: false })).toEqual({
      label: 'corp-idp',
      authorize: on.authorize,
      reachable: false,
    })
  })

  it.each([[null], [undefined], [{ ...on, enabled: false }], [{ ...on, authorize: null }], [{ ...on, authorize: { kc_idp_hint: 'corp-idp' } }]])(
    'shows nothing for %j',
    (state) => {
      expect(brokerSignInButton(state)).toBeNull()
    },
  )
})
