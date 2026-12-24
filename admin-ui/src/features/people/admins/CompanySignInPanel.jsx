import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

// Every string here is a `broker.*` key in people.json (en-US, fr-FR, ar-SA). The English
// defaultValue is the fallback; keep it equal to en-US/people.json.

const BROKER = '/admin/identity/broker'
const URL_FIELDS = ['issuer', 'authorization_url', 'token_url', 'jwks_url']
const EMPTY = {
  alias: '',
  display_name: '',
  issuer: '',
  authorization_url: '',
  token_url: '',
  jwks_url: '',
  client_id: '',
}

async function fetchBroker() {
  const { data } = await api.get(BROKER)
  return data
}

function formFrom(doc) {
  const out = { ...EMPTY }
  if (doc?.configured) {
    for (const k of Object.keys(EMPTY)) out[k] = typeof doc[k] === 'string' ? doc[k] : ''
  }
  return out
}

function detailOf(err, fallback) {
  const detail = err?.response?.data?.detail
  if (typeof detail === 'string' && detail) return detail
  if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg)
  return fallback
}

/**
 * Superadmin-only company sign-in settings (W9-4 §4.1): one OIDC identity provider brokered by the
 * appliance's Keycloak. The page reads the sidecar's stored state only; Save, Test, Enable,
 * Disable, Apply again and Remove each go through the sidecar (which never fetches the provider).
 */
export function CompanySignInPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const qc = useQueryClient()
  const [form, setForm] = useState(EMPTY)
  const [secret, setSecret] = useState('')
  const [confirmRemove, setConfirmRemove] = useState(false)

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'identity-broker'],
    queryFn: fetchBroker,
  })

  useEffect(() => {
    setForm(formFrom(data))
  }, [data])

  function done(message) {
    qc.invalidateQueries({ queryKey: ['admin', 'identity-broker'] })
    if (message) toast(message)
  }

  const saveMut = useMutation({
    mutationFn: async (body) => (await api.put(BROKER, body)).data,
    onSuccess: () => {
      setSecret('')
      done(t('broker.saved', { defaultValue: 'Saved. Run the Test before you turn it on.' }))
    },
    onError: (err) => toast(detailOf(err, t('broker.saveFailed', { defaultValue: 'Could not save.' }))),
  })

  const actionMut = useMutation({
    mutationFn: async ({ path }) => (await api.post(`${BROKER}/${path}`, {})).data,
    onSuccess: () => done(''),
    onError: (err) => toast(detailOf(err, t('broker.actionFailed', { defaultValue: 'That did not work.' }))),
  })

  const removeMut = useMutation({
    mutationFn: async () => (await api.delete(BROKER)).data,
    onSuccess: () => {
      setConfirmRemove(false)
      done(t('broker.removed', { defaultValue: 'Company sign-in removed.' }))
    },
    onError: (err) => toast(detailOf(err, t('broker.removeFailed', { defaultValue: 'Could not remove.' }))),
  })

  if (isPending) return <State kind="skeleton" title={t('broker.title', { defaultValue: 'Company sign-in' })} />
  if (isError) {
    return (
      <State kind="error" title={t('broker.loadError', { defaultValue: 'Company sign-in could not be read' })} onAction={() => refetch()}>
        {detailOf(error, error?.message || '')}
      </State>
    )
  }

  // Ruling W9-4 LITE: Lite is frozen; company sign-in is not available there. One line, no form.
  if (data?.lite === true) {
    return (
      <p className="text-sm text-ink-slate" data-testid="broker-lite">
        {t('broker.liteUnavailable', { defaultValue: 'Company sign-in is not available on Lite.' })}
      </p>
    )
  }

  if (data?.sso_enabled === false) {
    return (
      <div data-testid="broker-sso-off">
        <Notice tone="info" title={t('broker.ssoOffTitle', { defaultValue: 'Single sign-on is off' })}>
          {typeof data.detail === 'string' && data.detail
            ? data.detail
            : t('broker.ssoOffBody', { defaultValue: 'Turn on single sign-on first; company sign-in goes through it.' })}
        </Notice>
      </div>
    )
  }

  const configured = data?.configured === true
  const httpsConsole = data?.https_console !== false
  const busy = saveMut.isPending || actionMut.isPending || removeMut.isPending
  const filled = Object.keys(EMPTY).every((k) => form[k].trim() !== '')
  const secretNeeded = !configured || data?.client_secret_state === 'reenter' || data?.client_secret_state === 'missing'
  const canSave = httpsConsole && !busy && filled && (!secretNeeded || secret !== '')
  const test = data?.test || { state: 'untested', ok: false, detail: '' }
  const apply = data?.apply || null
  const tested = test.state === 'tested' && test.ok === true

  function set(key) {
    return (event) => setForm((prev) => ({ ...prev, [key]: event.target.value }))
  }

  function submit(event) {
    event.preventDefault()
    if (!canSave) return
    const body = {}
    for (const k of Object.keys(EMPTY)) body[k] = form[k].trim()
    if (secret !== '') body.client_secret = secret
    saveMut.mutate(body)
  }

  const fieldLabels = {
    alias: t('broker.alias', { defaultValue: 'Short name (letters, digits, -)' }),
    display_name: t('broker.displayName', { defaultValue: 'Name on the sign-in button' }),
    issuer: t('broker.issuer', { defaultValue: 'Issuer URL' }),
    authorization_url: t('broker.authorizationUrl', { defaultValue: 'Authorization URL' }),
    token_url: t('broker.tokenUrl', { defaultValue: 'Token URL' }),
    jwks_url: t('broker.jwksUrl', { defaultValue: 'Keys (JWKS) URL' }),
    client_id: t('broker.clientId', { defaultValue: 'Client ID' }),
  }
  const testIds = {
    alias: 'broker-alias',
    display_name: 'broker-display-name',
    issuer: 'broker-issuer',
    authorization_url: 'broker-authorization-url',
    token_url: 'broker-token-url',
    jwks_url: 'broker-jwks-url',
    client_id: 'broker-client-id',
  }

  return (
    <div className="flex flex-col gap-4" data-testid="company-sign-in-panel">
      {typeof data?.honesty === 'string' && data.honesty ? (
        <Notice tone="info" title={t('broker.title', { defaultValue: 'Company sign-in' })}>
          {data.honesty}
        </Notice>
      ) : null}

      {/* Q4 (R3c): the private-CA obligation, stated plainly. */}
      <div data-testid="broker-private-ca">
        <Notice tone="info" title={t('broker.privateCaTitle', { defaultValue: 'Provider with a private certificate authority' })}>
          {t('broker.privateCaBody', {
            defaultValue:
              'Put its CA certificate in /var/lib/amastan/keycloak-truststore on the appliance, then restart the identity service (stack-restart from the appliance console). A new or replaced CA is not used before that restart. There is no way to skip the certificate check.',
          })}
        </Notice>
      </div>

      {!httpsConsole ? (
        <div data-testid="broker-https-needed">
          <Notice tone="warning" title={t('broker.httpsTitle', { defaultValue: 'HTTPS console needed' })}>
            {t('broker.httpsBody', {
              defaultValue: 'Company sign-in can be changed only when the console is served over HTTPS.',
            })}
          </Notice>
        </div>
      ) : null}

      {data?.pending_removal ? (
        <Notice tone="warning" title={t('broker.pendingRemovalTitle', { defaultValue: 'Removal not finished' })}>
          {t('broker.pendingRemovalBody', {
            name: data.pending_removal,
            defaultValue: '{{name}} is removed here but not yet from the identity service. Press Apply again.',
          })}
        </Notice>
      ) : null}

      {configured ? (
        <section className="flex flex-wrap items-center gap-2" aria-label={t('broker.status', { defaultValue: 'Status' })}>
          <Chip tone={data.enabled ? 'allow' : 'neutral'}>
            {data.enabled ? t('broker.on', { defaultValue: 'On' }) : t('broker.off', { defaultValue: 'Off' })}
          </Chip>
          <Chip tone={tested ? 'allow' : test.state === 'failed' ? 'block' : 'neutral'}>
            {tested
              ? t('broker.testPassed', { defaultValue: 'Test passed' })
              : test.state === 'failed'
                ? t('broker.testFailed', { defaultValue: 'Test failed' })
                : t('broker.untested', { defaultValue: 'Not tested' })}
          </Chip>
          {apply ? (
            <Chip tone={apply.state === 'applied' ? 'allow' : apply.state === 'failed' ? 'block' : 'safe'}>
              {apply.state === 'applied'
                ? t('broker.applied', { defaultValue: 'Applied' })
                : apply.state === 'failed'
                  ? t('broker.applyFailed', { defaultValue: 'Apply failed' })
                  : t('broker.requested', { defaultValue: 'Waiting to apply' })}
            </Chip>
          ) : null}
        </section>
      ) : null}

      {test.detail ? (
        <p className="text-sm text-ink-slate" data-testid="broker-test-detail">
          {test.detail}
        </p>
      ) : null}
      {apply?.detail ? (
        <p className="text-sm text-ink-slate" data-testid="broker-apply-detail">
          {apply.detail}
        </p>
      ) : null}
      {apply?.state === 'applied' && apply.at ? (
        <p className="text-xs text-ink-faint">
          {t('broker.appliedAt', { at: apply.at, defaultValue: 'Applied at {{at}}' })}
        </p>
      ) : null}

      <form className="flex flex-col gap-3" onSubmit={submit} data-testid="broker-form">
        {Object.keys(EMPTY).map((key) => (
          <Field
            key={key}
            id={`broker-${key}`}
            data-testid={testIds[key]}
            label={fieldLabels[key]}
            value={form[key]}
            onChange={set(key)}
            mono={URL_FIELDS.includes(key) || key === 'alias' || key === 'client_id'}
            disabled={key === 'alias' && configured}
            inputMode={URL_FIELDS.includes(key) ? 'url' : undefined}
            autoComplete="off"
            spellCheck={false}
          />
        ))}
        <Field
          id="broker-client-secret"
          data-testid="broker-client-secret"
          type="password"
          label={t('broker.clientSecret', { defaultValue: 'Client secret' })}
          hint={
            data?.client_secret_set
              ? t('broker.secretKept', {
                  fingerprint: data.client_secret_fingerprint || '',
                  defaultValue: 'Stored (fingerprint {{fingerprint}}). Leave empty to keep it.',
                })
              : undefined
          }
          value={secret}
          onChange={(event) => setSecret(event.target.value)}
          autoComplete="new-password"
        />
        {data?.client_secret_state === 'reenter' ? (
          <div data-testid="broker-secret-reenter">
            <Notice tone="warning" title={t('broker.reenterTitle', { defaultValue: 'Enter the client secret again' })}>
              {t('broker.reenterBody', {
                defaultValue: 'The stored secret cannot be read on this appliance (for example after a restore onto a new box).',
              })}
            </Notice>
          </div>
        ) : null}
        {configured && data?.redirect_uri ? (
          <p className="text-xs text-ink-slate">
            {t('broker.redirectUri', { defaultValue: 'Redirect URI to register with your provider:' })}{' '}
            <span className="font-mono" dir="ltr">
              {data.redirect_uri}
            </span>
          </p>
        ) : null}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" data-testid="broker-save" disabled={!canSave}>
            {t('broker.save', { defaultValue: 'Save' })}
          </Button>
          {configured ? (
            <>
              <Button
                variant="secondary"
                data-testid="broker-test"
                disabled={!httpsConsole || busy}
                onClick={() => actionMut.mutate({ path: 'test' })}
              >
                {t('broker.test', { defaultValue: 'Test' })}
              </Button>
              {data.enabled ? (
                <Button
                  variant="secondary"
                  data-testid="broker-disable"
                  disabled={!httpsConsole || busy}
                  onClick={() => actionMut.mutate({ path: 'disable' })}
                >
                  {t('broker.disable', { defaultValue: 'Turn off' })}
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  data-testid="broker-enable"
                  disabled={!httpsConsole || busy || !tested}
                  onClick={() => actionMut.mutate({ path: 'enable' })}
                >
                  {t('broker.enable', { defaultValue: 'Turn on' })}
                </Button>
              )}
              {apply && apply.state !== 'applied' ? (
                <Button
                  variant="secondary"
                  data-testid="broker-apply"
                  disabled={!httpsConsole || busy}
                  onClick={() => actionMut.mutate({ path: 'apply' })}
                >
                  {t('broker.applyAgain', { defaultValue: 'Apply again' })}
                </Button>
              ) : null}
              <Button
                variant="danger-outline"
                data-testid="broker-remove"
                disabled={!httpsConsole || busy}
                onClick={() => setConfirmRemove(true)}
              >
                {t('broker.remove', { defaultValue: 'Remove' })}
              </Button>
            </>
          ) : null}
        </div>
      </form>

      <Dialog
        open={confirmRemove}
        danger
        title={t('broker.removeTitle', { defaultValue: 'Remove company sign-in?' })}
        description={t('broker.removeBody', {
          defaultValue: 'People stop signing in with this provider and its role mappings are removed. Local sign-in keeps working.',
        })}
        confirmLabel={t('broker.removeConfirm', { defaultValue: 'Remove company sign-in' })}
        onClose={() => setConfirmRemove(false)}
        onConfirm={() => removeMut.mutate()}
      />
    </div>
  )
}
