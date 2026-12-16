import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  deleteKerberosKeytab,
  getKerberosStatus,
  postKerberosConfigure,
  postKerberosKeytab,
  postKerberosSpnegoProbe,
} from '@/shared/lib/adminApi.js'
import { loadSignInOptions } from '@/shared/config/oidc.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

function statusTone(status) {
  if (status === 'working') return 'info'
  if (status === 'sso_off') return 'info'
  return 'warning'
}

/**
 * Directory › Connection — Windows login (IdP Kerberos keytab + SPNEGO probe).
 * Superadmin + SSO on only. Never claims per-user web rules.
 */
export default function WindowsLoginPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const { isSuperadmin } = useAuth()
  const fileRef = useRef(null)
  const [spn, setSpn] = useState('')
  const [realm, setRealm] = useState('')
  const [negotiate, setNegotiate] = useState('')
  const [probeMsg, setProbeMsg] = useState(null)

  const ssoQ = useQuery({
    queryKey: ['auth', 'sign-in-options'],
    queryFn: () => loadSignInOptions(),
    staleTime: 30_000,
  })
  const q = useQuery({
    queryKey: ['admin', 'identity', 'kerberos'],
    queryFn: () => getKerberosStatus(),
    enabled: Boolean(isSuperadmin),
  })

  const uploadMut = useMutation({
    mutationFn: async () => {
      const file = fileRef.current?.files?.[0]
      if (!file) throw new Error(t('identity.windowsLogin.needFile'))
      if (!spn.trim()) throw new Error(t('identity.windowsLogin.needSpn'))
      return postKerberosKeytab({ file, spn: spn.trim() })
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'kerberos'] })
      toast(t('identity.windowsLogin.uploadOk'))
      if (fileRef.current) fileRef.current.value = ''
    },
    onError: (err) => setProbeMsg({ ok: false, text: formatApiError(err) }),
  })

  const cfgMut = useMutation({
    mutationFn: () =>
      postKerberosConfigure({
        spn: spn.trim() || q.data?.spn || '',
        kerberos_realm: realm.trim(),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'kerberos'] })
      toast(t('identity.windowsLogin.configureOk'))
    },
    onError: (err) => setProbeMsg({ ok: false, text: formatApiError(err) }),
  })

  const probeMut = useMutation({
    mutationFn: () => postKerberosSpnegoProbe(negotiate.trim() ? { negotiate: negotiate.trim() } : {}),
    onSuccess: (data) => {
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'kerberos'] })
      setProbeMsg({
        ok: Boolean(data?.ok),
        text: data?.ok
          ? t('identity.windowsLogin.probeOk')
          : data?.detail || t('identity.windowsLogin.probeFailed'),
      })
    },
    onError: (err) => setProbeMsg({ ok: false, text: formatApiError(err) }),
  })

  const deleteMut = useMutation({
    mutationFn: () => deleteKerberosKeytab(),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin', 'identity', 'kerberos'] })
      toast(t('identity.windowsLogin.deleteOk'))
    },
    onError: (err) => setProbeMsg({ ok: false, text: formatApiError(err) }),
  })

  if (!isSuperadmin) {
    return (
      <Notice tone="info" title={t('identity.windowsLogin.superadminOnlyTitle')}>
        {t('identity.windowsLogin.superadminOnlyBody')}
      </Notice>
    )
  }

  if (q.isLoading) {
    return <State kind="skeleton" title={t('identity.windowsLogin.loading')} />
  }

  const ssoOn = ssoQ.data?.sso_enabled === true || q.data?.sso_enabled === true
  const status = q.data?.windows_login_status || 'not_working'

  if (!ssoOn || q.data?.sso_enabled === false) {
    return (
      <section className="grid gap-3" aria-labelledby="windows-login-head">
        <h2 id="windows-login-head" className="text-sm font-semibold">
          {t('identity.windowsLogin.title')}
        </h2>
        <Notice tone="info" title={t('identity.windowsLogin.ssoOffTitle')}>
          {t('identity.windowsLogin.ssoOffBody')}
        </Notice>
      </section>
    )
  }

  return (
    <section className="grid gap-3" aria-labelledby="windows-login-head">
      <h2 id="windows-login-head" className="text-sm font-semibold">
        {t('identity.windowsLogin.title')}
      </h2>
      <p className="text-ink-slate text-xs">{t('identity.windowsLogin.lead')}</p>
      <Notice tone={statusTone(status)} title={t(`identity.windowsLogin.status.${status}`)}>
        {q.data?.detail || t('identity.windowsLogin.everyoneWeb')}
      </Notice>
      {q.data?.keytab_present ? (
        <p className="text-ink-slate text-xs font-mono">
          {t('identity.windowsLogin.keytabMeta', {
            sha: (q.data.sha256 || '').slice(0, 12),
            mode: q.data.mode || '—',
            spn: q.data.spn || '—',
          })}
        </p>
      ) : null}
      <Field
        id="kerberos-spn"
        label={t('identity.windowsLogin.spn')}
        value={spn}
        onChange={(e) => setSpn(e.target.value)}
        placeholder={t('identity.windowsLogin.spnPlaceholder')}
      />
      <div className="grid gap-1">
        <label className="text-[0.8125rem] font-medium text-ink" htmlFor="kerberos-keytab">
          {t('identity.windowsLogin.keytabFile')}
        </label>
        <input id="kerberos-keytab" ref={fileRef} type="file" accept=".keytab,application/octet-stream" />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" disabled={uploadMut.isPending} onClick={() => uploadMut.mutate()}>
          {uploadMut.isPending ? t('identity.windowsLogin.uploading') : t('identity.windowsLogin.upload')}
        </Button>
        <Button type="button" variant="secondary" disabled={deleteMut.isPending || !q.data?.keytab_present} onClick={() => deleteMut.mutate()}>
          {t('identity.windowsLogin.remove')}
        </Button>
      </div>
      <Field
        id="kerberos-realm"
        label={t('identity.windowsLogin.realm')}
        value={realm}
        onChange={(e) => setRealm(e.target.value)}
        placeholder="CORP.EXAMPLE"
      />
      <Button type="button" variant="secondary" disabled={cfgMut.isPending || !q.data?.keytab_present} onClick={() => cfgMut.mutate()}>
        {cfgMut.isPending ? t('identity.windowsLogin.configuring') : t('identity.windowsLogin.configure')}
      </Button>
      <Field
        id="kerberos-negotiate"
        label={t('identity.windowsLogin.negotiate')}
        value={negotiate}
        onChange={(e) => setNegotiate(e.target.value)}
        placeholder={t('identity.windowsLogin.negotiatePlaceholder')}
      />
      <Button type="button" disabled={probeMut.isPending} onClick={() => probeMut.mutate()}>
        {probeMut.isPending ? t('identity.windowsLogin.probing') : t('identity.windowsLogin.test')}
      </Button>
      {probeMsg ? (
        <Notice tone={probeMsg.ok ? 'info' : 'warning'} title={probeMsg.ok ? t('identity.windowsLogin.probeOkTitle') : t('identity.windowsLogin.probeFailedTitle')}>
          {probeMsg.text}
        </Notice>
      ) : null}
      <p className="text-ink-slate text-xs">{t('identity.windowsLogin.honesty')}</p>
    </section>
  )
}
