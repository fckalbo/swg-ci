import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { ROLE_OPTIONS } from '../lib/adminRoles.js'
import { createApiToken, listApiTokens, revokeApiToken } from '../lib/adminAccountsApi.js'

const DEFAULT_DAYS = 90
const MAX_DAYS = 365
/** W9-2: a customer Prometheus reads /federate on the Admin UI TLS listener only. */
const FEDERATE_PORT = 8443
const PRIVACY_PROFILES = ['operations', 'blocks_incidents']

/** Federate address on the management host the operator uses (never a data-plane address). */
export function federateUrl(hostname) {
  const raw = String(hostname || '').trim()
  const host = raw.includes(':') && !raw.startsWith('[') ? `[${raw}]` : raw
  return `https://${host || '<management address>'}:${FEDERATE_PORT}/federate`
}

/** The scrape job the customer adds (design §2.4). The token stays in a file on their side. */
export function sampleScrapeJob(name, hostname) {
  const box = String(name || 'amastan').trim() || 'amastan'
  const target = federateUrl(hostname).replace(/^https:\/\//, '').replace(/\/federate$/, '')
  return [
    `- job_name: amastan-${box}`,
    '  scheme: https',
    '  metrics_path: /federate',
    '  honor_labels: true',
    '  scrape_interval: 60s',
    `  authorization: { credentials_file: /etc/prometheus/amastan-${box}.token }`,
    '  tls_config: { ca_file: /etc/prometheus/amastan-admin-ui-ca.pem }',
    `  static_configs: [{ targets: ["${target}"], labels: { amastan_box: "${box}" } }]`,
  ].join('\n')
}

/** @param {unknown} data */
function normalizeTokens(data) {
  if (!data) return []
  if (Array.isArray(data)) return data
  if (Array.isArray(data.tokens)) return data.tokens
  return []
}

function formatWhen(v) {
  if (v == null || v === '') return '—'
  if (typeof v === 'number') return new Date(v * (v < 1e12 ? 1000 : 1)).toLocaleString()
  try {
    return new Date(v).toLocaleString()
  } catch {
    return String(v)
  }
}

/**
 * API tokens list / create (secret once) / revoke.
 * Tokens never administer accounts, roles, passwords, security settings or other tokens.
 */
export function ApiTokensPanel() {
  const { t } = useTranslation('people')
  const toast = useToast()
  const { user, isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const isSso = user?.method === 'sso'
  const [openCreate, setOpenCreate] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState('auditor')
  const [purpose, setPurpose] = useState('console')
  const [profile, setProfile] = useState('operations')
  const [createdMeta, setCreatedMeta] = useState(null)
  const [days, setDays] = useState(String(DEFAULT_DAYS))
  const [createdToken, setCreatedToken] = useState('')
  const [revokeTarget, setRevokeTarget] = useState(null)
  const [actionError, setActionError] = useState('')

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'api-tokens'],
    queryFn: listApiTokens,
    enabled: isSuperadmin && !isSso,
  })

  function parseExpiresDays(raw) {
    const trimmed = String(raw ?? '').trim()
    if (!/^\d+$/.test(trimmed)) return null
    const n = Number(trimmed)
    if (!Number.isInteger(n) || n < 1 || n > MAX_DAYS) return null
    return n
  }

  const daysError = (() => {
    if (days === '') return null
    return parseExpiresDays(days) == null ? t('apiTokens.expiresInvalid') : null
  })()

  const createMut = useMutation({
    mutationFn: (expiresInDays) =>
      createApiToken(
        purpose === 'metrics'
          ? { name: name.trim(), scope: 'metrics_read', privacy_profile: profile, expires_in_days: expiresInDays }
          : { name: name.trim(), role, expires_in_days: expiresInDays },
      ),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['admin', 'api-tokens'] })
      setCreatedToken(String(res?.token || ''))
      setCreatedMeta(res?.scope === 'metrics_read' ? { name: name.trim() } : null)
      setName('')
      setRole('auditor')
      setPurpose('console')
      setProfile('operations')
      setDays(String(DEFAULT_DAYS))
      setActionError('')
    },
    onError: (err) => {
      const detail = err?.response?.data?.detail
      setActionError(typeof detail === 'string' ? detail : err?.message || t('apiTokens.createFailed'))
    },
  })

  const revokeMut = useMutation({
    mutationFn: (tokenId) => revokeApiToken({ token_id: tokenId }),
    onSuccess: () => {
      setRevokeTarget(null)
      qc.invalidateQueries({ queryKey: ['admin', 'api-tokens'] })
      toast(t('apiTokens.revokeOk'))
    },
    onError: (err) => {
      const detail = err?.response?.data?.detail
      toast(typeof detail === 'string' ? detail : err?.message || t('apiTokens.revokeFailed'))
    },
  })

  if (isSso) {
    return (
      <Notice tone="info" title={t('apiTokens.ssoTitle')}>
        {t('apiTokens.ssoBody')}
      </Notice>
    )
  }

  const rows = normalizeTokens(data)

  return (
    <div className="flex flex-col gap-4" data-testid="api-tokens-panel">
      <Notice tone="info" title={t('apiTokens.limitsTitle')}>
        {t('apiTokens.limitsBody')}
      </Notice>

      <div className="flex justify-end">
        <Button type="button" onClick={() => { setOpenCreate(true); setCreatedToken(''); setActionError('') }}>
          {t('apiTokens.create')}
        </Button>
      </div>

      {isError ? (
        <State kind="error" title={t('apiTokens.loadError')} onAction={() => refetch()}>
          {error?.message}
        </State>
      ) : null}
      {isPending ? <State kind="skeleton" title={t('apiTokens.title')} /> : null}
      {!isPending && !isError && rows.length === 0 ? (
        <State kind="empty" title={t('apiTokens.emptyTitle')}>
          {t('apiTokens.emptyBody')}
        </State>
      ) : null}

      {!isPending && !isError && rows.length > 0 ? (
        <TableFrame label={t('apiTokens.title')}>
          <TableHead>
            <TableRow>
              <TableCell header>{t('apiTokens.colName')}</TableCell>
              <TableCell header>{t('apiTokens.colRole')}</TableCell>
              <TableCell header>{t('apiTokens.metrics.colScope')}</TableCell>
              <TableCell header>{t('apiTokens.colCreated')}</TableCell>
              <TableCell header>{t('apiTokens.colExpires')}</TableCell>
              <TableCell header>{t('apiTokens.colLastUsed')}</TableCell>
              <TableCell header>{t('apiTokens.colActions')}</TableCell>
            </TableRow>
          </TableHead>
          <tbody>
            {rows.map((tok) => (
              <TableRow key={tok.token_id || tok.prefix}>
                <TableCell host>
                  {tok.name}
                  {tok.prefix ? (
                    <span className="ms-2 font-mono text-xs text-ink-faint">{tok.prefix}…</span>
                  ) : null}
                </TableCell>
                <TableCell>{tok.role ? <Chip tone="accent">{tok.role}</Chip> : '—'}</TableCell>
                <TableCell>
                  {tok.scope === 'metrics_read'
                    ? t('apiTokens.metrics.scopeMetrics', {
                        profile: t(`apiTokens.metrics.profileShort.${tok.privacy_profile || 'operations'}`),
                      })
                    : t('apiTokens.metrics.scopeConsole')}
                </TableCell>
                <TableCell>{formatWhen(tok.created_at)}</TableCell>
                <TableCell>{formatWhen(tok.expires_at)}</TableCell>
                <TableCell>
                  {tok.last_used_at
                    ? t('apiTokens.lastUsedFrom', {
                        when: formatWhen(tok.last_used_at),
                        from: tok.last_used_ip || t('apiTokens.unknownAddress'),
                      })
                    : t('apiTokens.neverUsed')}
                </TableCell>
                <TableCell>
                  <Button
                    type="button"
                    variant="danger"
                   
                    disabled={revokeMut.isPending}
                    onClick={() => setRevokeTarget(tok)}
                  >
                    {t('apiTokens.revoke')}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </tbody>
        </TableFrame>
      ) : null}

      <Dialog
        open={openCreate}
        title={createdToken ? t('apiTokens.tokenOnceTitle') : t('apiTokens.createTitle')}
        description={createdToken ? t('apiTokens.tokenOnceBody') : t('apiTokens.createDescription')}
        onClose={() => {
          if (createMut.isPending) return
          setOpenCreate(false)
          setCreatedToken('')
          setCreatedMeta(null)
        }}
        onConfirm={() => {
          if (createdToken) {
            setOpenCreate(false)
            setCreatedToken('')
            setCreatedMeta(null)
            return
          }
          const parsed = parseExpiresDays(days)
          if (parsed == null) {
            setActionError(t('apiTokens.expiresInvalid'))
            return
          }
          setActionError('')
          createMut.mutate(parsed)
        }}
        confirmLabel={
          createdToken
            ? t('apiTokens.done')
            : createMut.isPending
              ? t('apiTokens.creating')
              : t('apiTokens.create')
        }
        confirmDisabled={
          createMut.isPending ||
          (!createdToken &&
            (name.trim().length < 1 || (purpose === 'console' && !role) || parseExpiresDays(days) == null))
        }
        inline
      >
        {createdToken ? (
          <div className="flex flex-col gap-2">
            <p className="break-all font-mono text-sm" dir="ltr" data-testid="api-token-secret">
              {createdToken}
            </p>
            <Button
              type="button"
              variant="secondary"
              onClick={() => void navigator.clipboard.writeText(createdToken)}
            >
              {t('signIn.copyCodes')}
            </Button>
            {createdMeta && window.location.protocol !== 'https:' ? (
              // W9-2 §2.3: /federate is served on the HTTPS console only; the token stays valid for later.
              <div className="flex flex-col gap-2" data-testid="metrics-token-howto">
                <p className="text-sm text-ink" data-testid="metrics-pull-needs-https">
                  {t('apiTokens.metrics.pullNeedsHttps')}
                </p>
              </div>
            ) : null}
            {createdMeta && window.location.protocol === 'https:' ? (
              <div className="flex flex-col gap-2" data-testid="metrics-token-howto">
                <p className="text-sm text-ink">
                  {t('apiTokens.metrics.onceBody', { url: federateUrl(window.location.hostname) })}
                </p>
                <p className="text-sm text-ink">{t('apiTokens.metrics.instanceNote')}</p>
                <p className="text-sm font-medium text-ink">{t('apiTokens.metrics.sampleJob')}</p>
                <pre className="overflow-x-auto rounded-md bg-panel p-2 font-mono text-xs" dir="ltr">
                  {sampleScrapeJob(createdMeta.name, window.location.hostname)}
                </pre>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() =>
                    void navigator.clipboard.writeText(sampleScrapeJob(createdMeta.name, window.location.hostname))
                  }
                >
                  {t('apiTokens.metrics.copyJob')}
                </Button>
              </div>
            ) : null}
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            {actionError ? <p className="text-sm text-block">{actionError}</p> : null}
            <Field id="tok-name" label={t('apiTokens.name')} value={name} onChange={(e) => setName(e.target.value)} />
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium text-ink">{t('apiTokens.metrics.purpose')}</span>
              <select
                className="rounded-md border border-seam bg-panel px-2 py-1.5"
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                data-testid="api-token-purpose"
              >
                <option value="console">{t('apiTokens.metrics.purposeConsole')}</option>
                <option value="metrics">{t('apiTokens.metrics.purposeMetrics')}</option>
              </select>
            </label>
            {purpose === 'console' ? (
              <label className="flex flex-col gap-1 text-sm">
                <span className="font-medium text-ink">{t('apiTokens.role')}</span>
                <select
                  className="rounded-md border border-seam bg-panel px-2 py-1.5"
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                >
                  {ROLE_OPTIONS.filter((r) => r !== 'superadmin' || user?.roles?.includes('superadmin')).map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <label className="flex flex-col gap-1 text-sm">
                <span className="font-medium text-ink">{t('apiTokens.metrics.profile')}</span>
                <select
                  className="rounded-md border border-seam bg-panel px-2 py-1.5"
                  value={profile}
                  onChange={(e) => setProfile(e.target.value)}
                  data-testid="api-token-profile"
                >
                  {PRIVACY_PROFILES.map((p) => (
                    <option key={p} value={p}>
                      {t(`apiTokens.metrics.profileLong.${p}`)}
                    </option>
                  ))}
                </select>
                <span className="text-xs text-ink-faint">{t('apiTokens.metrics.profileHint')}</span>
              </label>
            )}
            <Field
              id="tok-days"
              label={t('apiTokens.expiresDays')}
              type="text"
              inputMode="numeric"
              value={days}
              onChange={(e) => setDays(e.target.value)}
              error={daysError || undefined}
              hint={daysError ? undefined : t('apiTokens.expiresHint')}
            />
          </div>
        )}
      </Dialog>

      <Dialog
        open={Boolean(revokeTarget)}
        title={t('apiTokens.revokeTitle')}
        description={t('apiTokens.revokeBody', { name: revokeTarget?.name || '' })}
        danger
        onClose={() => !revokeMut.isPending && setRevokeTarget(null)}
        onConfirm={() => revokeTarget?.token_id && revokeMut.mutate(revokeTarget.token_id)}
        confirmLabel={t('apiTokens.revoke')}
        confirmDisabled={revokeMut.isPending}
      />
    </div>
  )
}
