import { describe, expect, it } from 'vitest'
import { deriveAdLdap, domainToDc, parseAdLdap, parseDomainFromDn } from './adLdap.js'

describe('domainToDc', () => {
  it('splits a DNS domain into DC= parts', () => {
    expect(domainToDc('corp.amastan.local')).toBe('DC=corp,DC=amastan,DC=local')
    expect(parseDomainFromDn('OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local')).toBe(
      'corp.amastan.local',
    )
  })
})

describe('deriveAdLdap', () => {
  it('builds AD bind DN, domain search base, and ldap URL', () => {
    expect(
      deriveAdLdap({
        domain: 'corp.amastan.local',
        adminUser: 'Administrator',
        dcHost: '192.168.122.20',
      }),
    ).toEqual({
      connection_url: 'ldap://192.168.122.20:389',
      bind_dn: 'CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local',
      users_dn: 'DC=corp,DC=amastan,DC=local',
      user_object_class: 'user',
      username_ldap_attribute: 'sAMAccountName',
      use_start_tls: false,
    })
  })

  it('uses the domain name as host when no controller is given', () => {
    const d = deriveAdLdap({ domain: 'corp.amastan.local', adminUser: 'CORP\\Administrator' })
    expect(d.connection_url).toBe('ldap://corp.amastan.local:389')
    expect(d.bind_dn).toBe('CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local')
  })

  it('keeps an explicit DN or UPN', () => {
    expect(deriveAdLdap({ domain: 'corp.amastan.local', adminUser: 'admin@corp.amastan.local' }).bind_dn).toBe(
      'admin@corp.amastan.local',
    )
  })
})

describe('parseAdLdap', () => {
  it('reads the simple form back from Keycloak fields', () => {
    expect(
      parseAdLdap({
        connection_url: 'ldap://192.168.122.20:389',
        bind_dn: 'CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local',
        users_dn: 'OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local',
      }),
    ).toEqual({
      domain: 'corp.amastan.local',
      adminUser: 'Administrator',
      dcHost: '192.168.122.20',
    })
  })
})
