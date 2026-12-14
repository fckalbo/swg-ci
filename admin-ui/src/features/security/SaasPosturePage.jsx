import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Skeleton } from '@/components/ui/skeleton'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/shared/lib/api.js'
import HonestyBadge from './HonestyBadge.jsx'

function toB64(text) {
  return btoa(unescape(encodeURIComponent(text || '')))
}

export default function SaasPosturePage() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [entraTenant, setEntraTenant] = useState('')
  const [appId, setAppId] = useState('')
  const [certPem, setCertPem] = useState('')
  const [keyPem, setKeyPem] = useState('')
  const [selectedId, setSelectedId] = useState(null)

  const statusQ = useQuery({
    queryKey: ['admin', 'saas-posture', 'status'],
    queryFn: async () => (await api.get('/api/v1/saas-posture/status')).data,
  })
  const guideQ = useQuery({
    queryKey: ['admin', 'saas-posture', 'guide'],
    queryFn: async () => (await api.get('/api/v1/saas-posture/guide')).data,
  })
  const findingsQ = useQuery({
    queryKey: ['admin', 'saas-posture', 'findings'],
    queryFn: async () => (await api.get('/api/v1/saas-posture/findings?status=open')).data,
    enabled: Boolean(statusQ.data?.ff_saas_posture),
  })
  const inventoryQ = useQuery({
    queryKey: ['admin', 'saas-posture', 'inventory'],
    queryFn: async () => (await api.get('/api/v1/saas-posture/inventory')).data,
    enabled: Boolean(statusQ.data?.ff_saas_posture),
  })
  const detailQ = useQuery({
    queryKey: ['admin', 'saas-posture', 'finding', selectedId],
    queryFn: async () => (await api.get(`/api/v1/saas-posture/findings/${encodeURIComponent(selectedId)}`)).data,
    enabled: Boolean(selectedId),
  })

  const invalidate = () => qc.invalidateQueries({ queryKey: ['admin', 'saas-posture'] })

  const enableSim = useMutation({
    mutationFn: async () => (await api.post('/api/v1/saas-posture/sim/enable')).data,
    onSuccess: invalidate,
  })
  const enableFixture = useMutation({
    mutationFn: async () => (await api.post('/api/v1/saas-posture/fixture/enable')).data,
    onSuccess: invalidate,
  })
  const sync = useMutation({
    mutationFn: async () => (await api.post('/api/v1/saas-posture/sync')).data,
    onSuccess: invalidate,
  })
  const configure = useMutation({
    mutationFn: async () =>
      (
        await api.post('/api/v1/saas-posture/configure', {
          entra_tenant_id: entraTenant.trim(),
          app_id: appId.trim(),
          cert_pem_b64: toB64(certPem),
          key_pem_b64: toB64(keyPem),
          sim_mode: false,
        })
      ).data,
    onSuccess: invalidate,
  })
  const revoke = useMutation({
    mutationFn: async () => (await api.post('/api/v1/saas-posture/revoke')).data,
    onSuccess: invalidate,
  })

  const st = statusQ.data
  const enabled = Boolean(st?.ff_saas_posture)
  const connected = st?.state === 'connected'
  const degraded = st?.state === 'degraded' || st?.state === 'error'

  return (
    <div className="space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t('saasPosture.title')}</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t('saasPosture.subtitle')}</p>
      </div>

      <HonestyBadge
        tone={enabled && connected ? 'ok' : degraded ? 'bad' : 'warn'}
        title={
          !enabled
            ? t('saasPosture.badgeOff')
            : connected
              ? t('saasPosture.badgeOn')
              : degraded
                ? t('saasPosture.badgeDegraded')
                : t('saasPosture.badgePending')
        }
        detail={st?.honesty || t('saasPosture.honesty')}
      />

      {statusQ.isLoading ? (
        <Skeleton className="h-24 w-full" />
      ) : (
        <div className="space-y-2 text-sm">
          <p>
            <span className="text-muted-foreground">{t('saasPosture.state')}: </span>
            <span className="font-medium">{st?.state || 'not_configured'}</span>
            {st?.reason ? <span className="text-muted-foreground"> ({st.reason})</span> : null}
          </p>
          <p>
            <span className="text-muted-foreground">FF_SAAS_POSTURE: </span>
            {st?.ff_saas_posture ? 'on' : 'off'}
            {st?.graph_mode ? ` · ${st.graph_mode}` : st?.sim_mode ? ' · sim' : ''}
          </p>
          <p>
            <span className="text-muted-foreground">{t('saasPosture.counts')}: </span>
            inventory={st?.inventory_count ?? 0}, open findings={st?.findings_open ?? 0}
          </p>
          {st?.last_full_sweep_at ? (
            <p className="text-xs text-muted-foreground">
              {t('saasPosture.lastSweep')}: {st.last_full_sweep_at}
            </p>
          ) : null}
        </div>
      )}

      <section className="space-y-3">
        <h2 className="text-lg font-medium">{t('saasPosture.connectTitle')}</h2>
        <ol className="list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
          {(guideQ.data?.steps || []).map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
        <div className="grid max-w-2xl gap-2">
          <Input
            placeholder={t('saasPosture.entraTenant')}
            value={entraTenant}
            onChange={(e) => setEntraTenant(e.target.value)}
            disabled={!enabled}
          />
          <Input
            placeholder={t('saasPosture.appId')}
            value={appId}
            onChange={(e) => setAppId(e.target.value)}
            disabled={!enabled}
          />
          <textarea
            className="min-h-24 w-full rounded-md border bg-background p-2 font-mono text-xs"
            placeholder={t('saasPosture.certPem')}
            value={certPem}
            onChange={(e) => setCertPem(e.target.value)}
            disabled={!enabled}
          />
          <textarea
            className="min-h-24 w-full rounded-md border bg-background p-2 font-mono text-xs"
            placeholder={t('saasPosture.keyPem')}
            value={keyPem}
            onChange={(e) => setKeyPem(e.target.value)}
            disabled={!enabled}
          />
        </div>
      </section>

      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          disabled={!enabled || configure.isPending || !entraTenant || !appId || !certPem || !keyPem}
          onClick={() => configure.mutate()}
        >
          {t('saasPosture.saveCert')}
        </Button>
        <Button
          type="button"
          variant="secondary"
          disabled={!enabled || enableSim.isPending}
          onClick={() => enableSim.mutate()}
        >
          {t('saasPosture.enableSim')}
        </Button>
        <Button
          type="button"
          variant="secondary"
          disabled={!enabled || enableFixture.isPending}
          onClick={() => enableFixture.mutate()}
        >
          {t('saasPosture.enableFixture')}
        </Button>
        <Button type="button" disabled={!enabled || sync.isPending} onClick={() => sync.mutate()}>
          {t('saasPosture.sync')}
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={!enabled || revoke.isPending}
          onClick={() => revoke.mutate()}
        >
          {t('saasPosture.revoke')}
        </Button>
      </div>

      {sync.data ? (
        <p className="text-sm text-muted-foreground">
          Last sync: upserted={sync.data.upserted ?? '—'}, findings=
          {sync.data.findings_created ?? '—'}
        </p>
      ) : null}

      <section className="space-y-2">
        <h2 className="text-lg font-medium">{t('saasPosture.findings')}</h2>
        <p className="text-xs text-muted-foreground">{t('saasPosture.remediationNote')}</p>
        {findingsQ.isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : (
          <ul className="divide-y rounded-md border text-sm">
            {(findingsQ.data?.findings || []).length === 0 ? (
              <li className="p-3 text-muted-foreground">{t('saasPosture.noFindings')}</li>
            ) : (
              (findingsQ.data?.findings || []).map((f) => (
                <li key={f.finding_id} className="space-y-1 p-3">
                  <button
                    type="button"
                    className="text-left font-medium underline-offset-4 hover:underline"
                    onClick={() => setSelectedId(f.finding_id)}
                  >
                    {f.title}
                  </button>
                  <p className="text-xs text-muted-foreground">
                    {f.severity} · {f.finding_kind || '—'} · {f.owner_upn || '—'} · {f.share_scope} ·{' '}
                    {(f.signature_ids || []).join(', ')}
                  </p>
                </li>
              ))
            )}
          </ul>
        )}
      </section>

      {selectedId && detailQ.data ? (
        <section className="space-y-2 rounded-md border p-4 text-sm">
          <h2 className="text-lg font-medium">{t('saasPosture.findingDetail')}</h2>
          <p>{detailQ.data.finding?.detail}</p>
          {detailQ.data.m365_deep_link ? (
            <p>
              <a
                className="underline-offset-4 hover:underline"
                href={detailQ.data.m365_deep_link}
                target="_blank"
                rel="noreferrer"
              >
                {t('saasPosture.openM365')}
              </a>
            </p>
          ) : null}
          <p className="text-xs text-muted-foreground">
            {detailQ.data.outside_allow_advisory?.detail}
          </p>
          <pre className="overflow-x-auto whitespace-pre-wrap rounded bg-muted/40 p-3 text-xs">
            {detailQ.data.remediation_copy}
          </pre>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => navigator.clipboard?.writeText(detailQ.data.remediation_copy || '')}
          >
            {t('saasPosture.copyRemediation')}
          </Button>
        </section>
      ) : null}

      <section className="space-y-2">
        <h2 className="text-lg font-medium">{t('saasPosture.inventory')}</h2>
        {inventoryQ.isLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <ul className="divide-y rounded-md border text-sm">
            {(inventoryQ.data?.items || []).slice(0, 20).map((it) => (
              <li key={it.item_id} className="flex justify-between gap-4 p-3">
                <span className="truncate">{it.name}</span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {it.share_scope} · {it.owner_upn || '—'}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}
