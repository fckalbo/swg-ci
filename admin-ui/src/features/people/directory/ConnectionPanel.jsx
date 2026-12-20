import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getLdapFederation, postLdapFederation, postLdapTest } from '@/shared/lib/adminApi.js'
import { loadSignInOptions } from '@/shared/config/oidc.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { UnsavedChangesGuard } from '@/components/ksar/UnsavedChangesGuard.jsx'
import { defaultGroupsDn, deriveAdLdap, parseAdLdap } from '../lib/adLdap.js'
import { identityBadgeTone, identityLdapBadge } from '../lib/identityStatus.js'

function baselineFromServer(data) {
  if (!data) return null
  const simple = parseAdLdap(data)
  return {
    domain: simple.domain,
    adminUser: simple.adminUser,
    dcHost: simple.dcHost,
    connectionUrl: data.connection_url || '',
    bindDn: data.bind_dn || '',
    usersDn: data.users_dn || '',
    groupsDn: data.groups_dn || '',
    userObjectClass: data.user_object_class || 'user',
    usernameAttr: data.username_ldap_attribute || 'sAMAccountName',
    useStartTls: Boolean(data.use_start_tls),
  }
}

/** Directory › Connection — LDAP federation bind test and save (admin). */
export default function ConnectionPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['admin', 'identity', 'ldap'], queryFn: () => getLdapFederation() })
  const ssoQ = useQuery({
    queryKey: ['auth', 'sign-in-options'],
    queryFn: () => loadSignInOptions(),
    staleTime: 30_000,
  })

  const [domain, setDomain] = useState('')
  const [adminUser, setAdminUser] = useState('')
  const [dcHost, setDcHost] = useState('')
  const [connectionUrl, setConnectionUrl] = useState('')
  const [bindDn, setBindDn] = useState('')
  const [bindPassword, setBindPassword] = useState('')
  const [usersDn, setUsersDn] = useState('')
  const [groupsDn, setGroupsDn] = useState('')
  const [userObjectClass, setUserObjectClass] = useState('user')
  const [usernameAttr, setUsernameAttr] = useState('sAMAccountName')
  const [useStartTls, setUseStartTls] = useState(false)
  const [testMsg, setTestMsg] = useState(null)
  const resultRef = useRef(null)
  const [dirty, setDirty] = useState(false)
  const [advancedDirty, setAdvancedDirty] = useState(false)
  const [serverDrift, setServerDrift] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)

  const derived = useMemo(() => deriveAdLdap({ domain, adminUser, dcHost }), [domain, adminUser, dcHost])

  const payload = useMemo(() => {
    if (advancedDirty) {
      return {
        connection_url: connectionUrl,
        bind_dn: bindDn,
        users_dn: usersDn,
        // Blank: the appliance searches the whole domain (default_groups_dn).
        groups_dn: groupsDn,
        user_object_class: userObjectClass,
        username_ldap_attribute: usernameAttr,
        use_start_tls: useStartTls,
      }
    }
    // Keep a groups DN read from the appliance; a new domain resets it (applySimple).
    return { ...derived, groups_dn: groupsDn || defaultGroupsDn(derived.users_dn) }
  }, [advancedDirty, bindDn, connectionUrl, derived, groupsDn, userObjectClass, usernameAttr, usersDn, useStartTls])

  useEffect(() => {
    const next = baselineFromServer(q.data)
    if (!next) return
    if (dirty) {
      setServerDrift(true)
      return
    }
    setDomain(next.domain)
    setAdminUser(next.adminUser)
    setDcHost(next.dcHost)
    setConnectionUrl(next.connectionUrl)
    setBindDn(next.bindDn)
    setUsersDn(next.usersDn)
    setGroupsDn(next.groupsDn)
    setUserObjectClass(next.userObjectClass)
    setUsernameAttr(next.usernameAttr)
    setUseStartTls(next.useStartTls)
    setBindPassword('')
    setAdvancedDirty(false)
    setServerDrift(false)
  }, [q.data, dirty])

  const markDirty = () => {
    setDirty(true)
    setServerDrift(false)
  }

  const applySimple = (nextDomain, nextAdmin, nextDc) => {
    const d = deriveAdLdap({ domain: nextDomain, adminUser: nextAdmin, dcHost: nextDc })
    setConnectionUrl(d.connection_url)
    setBindDn(d.bind_dn)
    setUsersDn(d.users_dn)
    setGroupsDn(defaultGroupsDn(d.users_dn))
    setUserObjectClass(d.user_object_class)
    setUsernameAttr(d.username_ldap_attribute)
    setUseStartTls(d.use_start_tls)
    setAdvancedDirty(false)
  }

  const reloadFromServer = () => {
    const next = baselineFromServer(q.data)
    if (!next) return
    setDomain(next.domain)
    setAdminUser(next.adminUser)
    setDcHost(next.dcHost)
    setConnectionUrl(next.connectionUrl)
    setBindDn(next.bindDn)
    setUsersDn(next.usersDn)
    setGroupsDn(next.groupsDn)
    setUserObjectClass(next.userObjectClass)
    setUsernameAttr(next.usernameAttr)
    setUseStartTls(next.useStartTls)
    setBindPassword('')
    setDirty(false)
    setAdvancedDirty(false)
    setServerDrift(false)
  }

  const body = () => ({ ...payload, bind_password: bindPassword })

  const showResult = (ok, text) => {
    setTestMsg({ ok, text })
    queueMicrotask(() => resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }))
  }

  const saveMut = useMutation({
    mutationFn: () => postLdapFederation(body()),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'ldap'] })
      setBindPassword('')
      setDirty(false)
      setServerDrift(false)
      toast(t('identity.ldap.saveOk'))
    },
    onError: (err) => showResult(false, formatApiError(err)),
  })

  const testMut = useMutation({
    mutationFn: () => postLdapTest(body()),
    onSuccess: (data) => {
      setBindPassword('')
      showResult(Boolean(data.ok), data.detail || (data.ok ? t('identity.ldap.testOk') : t('common.failed')))
    },
    onError: (err) => showResult(false, formatApiError(err)),
  })

  const runTest = () => {
    if (!domain.trim() || !adminUser.trim()) {
      showResult(false, t('identity.ldap.needDomainAdmin'))
      return
    }
    if (!bindPassword.trim()) {
      showResult(false, t('identity.ldap.passwordRequired'))
      return
    }
    if (!canSubmit) {
      showResult(false, t('identity.ldap.needDomainAdmin'))
      return
    }
    testMut.mutate()
  }

  const configured = Boolean(q.data?.configured)
  const rawDetail = q.data?.detail || ''
  const keycloakMissing = /KEYCLOAK_ADMIN|Keycloak admin is not set/i.test(rawDetail)
  const statusLine = keycloakMissing
    ? t('identity.ldap.keycloakAdminMissing')
    : rawDetail
      ? `${q.data.status || t('identity.ldap.unconfigured')} — ${rawDetail}`
      : configured
        ? t('identity.ldap.active')
        : q.data?.status || t('identity.ldap.unconfigured')

  const badge = identityLdapBadge({
    configured,
    detail: rawDetail,
    lastSyncOk: q.data?.lastSyncOk,
    keycloakAdminOk: q.data?.keycloakAdminOk,
  })
  const badgeTitle =
    badge === 'connected'
      ? t('identity.ldap.badgeConnected')
      : badge === 'degraded'
        ? t('identity.ldap.badgeDegraded')
        : t('identity.ldap.badgeOff')

  const lastSyncLine = q.data?.last_sync
    ? t('identity.ldap.lastSyncAt', { at: q.data.last_sync })
    : t('identity.ldap.lastSyncNever')

  const canSubmit = Boolean(payload.connection_url && payload.bind_dn && payload.users_dn)
  const tone = identityBadgeTone(badge)

  if (q.isPending) {
    return <State kind="skeleton" title={t('identity.ldap.status')} />
  }

  if (q.isError) {
    return (
      <State kind="error" title={t('identity.ldap.loadFailed')} actionLabel={t('common.retry', { defaultValue: 'Retry' })} onAction={() => q.refetch()}>
        {formatApiError(q.error)}
      </State>
    )
  }

  const ssoOn = ssoQ.data?.sso_enabled === true
  const ssoOff = ssoQ.data?.sso_enabled === false
  const ssoUnknown = ssoQ.data?.sso_unknown === true
  const federationMissing =
    ssoOn && (q.data?.status === 'unconfigured' || !q.data?.connection_url)

  return (
    <>
      <UnsavedChangesGuard when={dirty} />
      <div className="flex flex-col gap-4">
      <Notice tone={tone === 'warn' ? 'warning' : 'info'} title={badgeTitle}>
        {q.data?.honesty || t('identity.ldap.defaultHonesty')}
      </Notice>
      {ssoQ.isSuccess ? (
        <div data-testid="sso-host-state">
          <Notice
            tone={ssoOn ? 'info' : 'warning'}
            title={
              ssoUnknown
                ? t('signIn.ssoUnknownTitle')
                : ssoOn
                  ? t('identity.ldap.ssoHostOnTitle')
                  : t('identity.ldap.ssoHostOffTitle')
            }
          >
            {ssoUnknown
              ? t('signIn.ssoUnknownBody')
              : ssoOn
                ? t('identity.ldap.ssoHostOnBody')
                : t('identity.ldap.ssoHostOffBody')}{' '}
            {t('identity.ldap.ssoHostChangeVia', {
              cmd: ssoQ.data?.change_via || 'amastan-priv runtime-set SWG_SSO_ENABLED=0|1 && amastan-priv stack-restart',
              impact: ssoQ.data?.restart_impact || t('identity.ldap.ssoRestartImpact'),
            })}
          </Notice>
        </div>
      ) : null}
      {federationMissing ? (
        <div data-testid="directory-resave-warning">
          <Notice tone="warning" title={t('identity.ldap.reSaveAfterUpgradeTitle')}>
            {t('identity.ldap.reSaveAfterUpgradeBody')}
          </Notice>
        </div>
      ) : null}
      {configured && q.data?.groups_mapper === 'missing' ? (
        <div data-testid="directory-groups-missing">
          <Notice tone="warning" title={t('identity.ldap.groupsMissingTitle')}>
            {t('identity.ldap.groupsMissingBody')}
          </Notice>
        </div>
      ) : null}
      {ssoOff ? (
        <Notice tone="info" title={t('identity.ldap.ssoOffDirectoryTitle')}>
          {t('identity.ldap.ssoOffDirectoryBody')}
        </Notice>
      ) : null}
      <p className="text-[0.8125rem] text-ink-slate">{statusLine}</p>
      <p className="text-xs text-ink-faint">{lastSyncLine}</p>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="text-sm font-semibold text-ink">{t('identity.ldap.connection')}</h2>
        <p className="mt-1 text-[0.8125rem] text-ink-slate">{t('identity.ldap.simpleHint')}</p>

        <div className="mt-4 flex flex-col gap-4">
          {serverDrift ? (
            <Notice tone="warning" title={t('identity.ldap.serverChanged')} action={<Button variant="secondary" size="sm" onClick={reloadFromServer}>{t('identity.ldap.reload')}</Button>}>
              {t('identity.ldap.serverChangedDetail')}
            </Notice>
          ) : null}

          {testMsg ? (
            <div ref={resultRef}>
              <Notice tone={testMsg.ok ? 'info' : 'warning'} title={testMsg.ok ? t('identity.ldap.testResult') : t('identity.ldap.testFailed')}>
                {testMsg.text}
              </Notice>
            </div>
          ) : null}

          <Field
            id="ad-domain"
            label={t('identity.ldap.domain')}
            value={domain}
            onChange={(e) => {
              const v = e.target.value
              setDomain(v)
              applySimple(v, adminUser, dcHost)
              markDirty()
            }}
            placeholder="corp.amastan.local"
            autoComplete="off"
          />
          <Field
            id="ad-admin"
            label={t('identity.ldap.adminUser')}
            value={adminUser}
            onChange={(e) => {
              const v = e.target.value
              setAdminUser(v)
              applySimple(domain, v, dcHost)
              markDirty()
            }}
            placeholder="Administrator"
            autoComplete="username"
          />
          <Field
            id="bind-pw"
            label={t('identity.ldap.adminPassword')}
            type="password"
            value={bindPassword}
            onChange={(e) => {
              setBindPassword(e.target.value)
              markDirty()
            }}
            placeholder={configured ? t('identity.ldap.passwordKeep') : t('identity.ldap.passwordRequired')}
            autoComplete="new-password"
            hint={t('identity.ldap.passwordNeverShown', { defaultValue: 'The password is never shown again after you leave this field.' })}
          />
          <Field
            id="ad-dc"
            label={t('identity.ldap.dcHost')}
            value={dcHost}
            onChange={(e) => {
              const v = e.target.value
              setDcHost(v)
              applySimple(domain, adminUser, v)
              markDirty()
            }}
            placeholder={t('identity.ldap.dcHostPlaceholder')}
            hint={t('identity.ldap.dcHostHint')}
            mono
          />

          {domain.trim() && adminUser.trim() ? (
            <p className="text-xs text-ink-faint" data-testid="ad-ldap-preview">
              {t('identity.ldap.preview', { bind: payload.bind_dn, url: payload.connection_url, base: payload.users_dn })}
            </p>
          ) : null}

          <Button type="button" variant="ghost" className="self-start" onClick={() => setAdvancedOpen((o) => !o)}>
            {t('identity.ldap.advanced')}
          </Button>

          {advancedOpen ? (
            <div className="flex flex-col gap-3 rounded-lg border border-seam bg-panel-sunk p-3">
              <Field id="ldap-url" label={t('identity.ldap.ldapUrl')} mono value={connectionUrl} onChange={(e) => { setConnectionUrl(e.target.value); setAdvancedDirty(true); markDirty() }} />
              <Field id="bind-dn" label={t('identity.ldap.bindDn')} mono value={bindDn} onChange={(e) => { setBindDn(e.target.value); setAdvancedDirty(true); markDirty() }} />
              <Field id="users-dn" label={t('identity.ldap.usersDn')} mono value={usersDn} onChange={(e) => { setUsersDn(e.target.value); setAdvancedDirty(true); markDirty() }} />
              <Field
                id="groups-dn"
                label={t('identity.ldap.groupsDn')}
                mono
                value={groupsDn}
                placeholder={defaultGroupsDn(usersDn || derived.users_dn) || 'DC=corp,DC=example'}
                hint={`${t('identity.ldap.groupsDnHint')} ${t('identity.ldap.groupsDnTrustHint')}`}
                onChange={(e) => { setGroupsDn(e.target.value); setAdvancedDirty(true); markDirty() }}
              />
              <Field id="uoc" label={t('identity.ldap.userClass')} value={userObjectClass} onChange={(e) => { setUserObjectClass(e.target.value); setAdvancedDirty(true); markDirty() }} />
              <Field id="uname" label={t('identity.ldap.usernameAttr')} value={usernameAttr} onChange={(e) => { setUsernameAttr(e.target.value); setAdvancedDirty(true); markDirty() }} />
              <Toggle id="tls" label={t('identity.ldap.startTls')} checked={useStartTls} onChange={(v) => { setUseStartTls(v); setAdvancedDirty(true); markDirty() }} />
            </div>
          ) : null}

          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="secondary" disabled={testMut.isPending} onClick={runTest}>
              {testMut.isPending ? t('identity.ldap.testing') : t('identity.ldap.test')}
            </Button>
            <Button type="button" disabled={saveMut.isPending || !canSubmit} onClick={() => saveMut.mutate()}>
              {saveMut.isPending ? t('common.saving') : t('common.save')}
            </Button>
          </div>
          <p className="text-xs text-ink-faint">{t('identity.ldap.footer')}</p>
        </div>
      </section>
      </div>
    </>
  )
}
