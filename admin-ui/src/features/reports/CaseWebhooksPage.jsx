import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { mapCaseWebhookEvent } from '@/features/reports/lib/webhookDelivery.js'

export default function CaseWebhooksPage() {
  const { t } = useTranslation('reports')
  const qc = useQueryClient()
  const toast = useToast()
  const [url, setUrl] = useState('')
  const [clearOpen, setClearOpen] = useState(false)

  const q = useQuery({
    queryKey: ['admin', 'webhooks', 'status'],
    queryFn: async () => (await api.get('/api/v1/security/webhooks/status')).data,
  })

  const configureMut = useMutation({
    mutationFn: async () =>
      (await api.post('/api/v1/security/webhooks/configure', { url, enabled: true })).data,
    onSuccess: () => {
      toast(t('caseWebhooks.saved'))
      setUrl('')
      void qc.invalidateQueries({ queryKey: ['admin', 'webhooks'] })
    },
  })

  const clearMut = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/webhooks/clear', {})).data,
    onSuccess: () => {
      toast(t('caseWebhooks.cleared'))
      setClearOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin', 'webhooks'] })
    },
  })

  const testMut = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/webhooks/test', {})).data,
    onSuccess: (data) => {
      toast(data.ok ? t('caseWebhooks.testOk') : t('caseWebhooks.testFail'))
      void qc.invalidateQueries({ queryKey: ['admin', 'webhooks'] })
    },
  })

  const s = q.data || {}
  const configured = Boolean(s.configured)
  const deliveries = s.deliveries || []

  return (
    <StandardPage
      title={t('caseWebhooks.title')}
      subtitle={t('caseWebhooks.subtitle')}
      honesty={s.honesty || t('caseWebhooks.honesty')}
    >
      {q.isPending ? <State kind="skeleton" title={t('caseWebhooks.loading')} /> : null}
      {q.isError ? (
        <State kind="error" title={t('caseWebhooks.loadError')}>
          {formatApiError(q.error)}
        </State>
      ) : null}

      {q.isSuccess ? (
        <>
          <article className="rounded-lg border border-seam bg-panel p-4">
            <h2 className="text-base font-semibold text-ink">{t('caseWebhooks.statusTitle')}</h2>
            <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.status')}</dt>
                <dd className="font-medium text-ink">{s.status || t('caseWebhooks.notConfigured')}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.urlMasked')}</dt>
                <dd className="font-mono text-xs text-ink">{s.url_masked || '—'}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.lastDelivery')}</dt>
                <dd className="font-medium text-ink">{s.last_delivery_at || t('caseWebhooks.never')}</dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.lastOk')}</dt>
                <dd className="font-medium text-ink">
                  {s.last_delivery_ok == null ? '—' : s.last_delivery_ok ? t('caseWebhooks.ok') : t('caseWebhooks.failed')}
                </dd>
              </div>
            </dl>
            {s.detail ? <p className="mt-2 text-xs text-ink-slate">{s.detail}</p> : null}
          </article>

          <article className="mt-4 rounded-lg border border-seam bg-panel p-4">
            <h2 className="text-base font-semibold text-ink">{t('caseWebhooks.configureTitle')}</h2>
            <p className="mt-1 text-xs text-ink-slate">{t('caseWebhooks.configureHint')}</p>
            <div className="mt-3 flex flex-wrap items-end gap-2">
              <Field
                id="case-webhook-url"
                className="min-w-[16rem] flex-1"
                label={t('caseWebhooks.url')}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example/amastan-cases"
              />
              <Button type="button" disabled={configureMut.isPending || !url.trim()} onClick={() => configureMut.mutate()}>
                {configureMut.isPending ? t('caseWebhooks.saving') : t('caseWebhooks.save')}
              </Button>
              <Button type="button" variant="secondary" disabled={testMut.isPending || !configured} onClick={() => testMut.mutate()}>
                {t('caseWebhooks.test')}
              </Button>
              <Button type="button" variant="ghost" disabled={!configured} onClick={() => setClearOpen(true)}>
                {t('caseWebhooks.clear')}
              </Button>
            </div>
            {configureMut.isError ? <p className="mt-2 text-sm text-block">{formatApiError(configureMut.error)}</p> : null}
          </article>

          {!configured ? (
            <div className="mt-4">
              <State kind="empty" title={t('caseWebhooks.emptyTitle')}>
                {t('caseWebhooks.emptyBody')}
              </State>
            </div>
          ) : null}

          {deliveries.length ? (
            <Table className="mt-4">
              <TableFrame label={t('caseWebhooks.deliveriesTitle')}>
                <TableHead>
                  <tr>
                    <TableCell header>{t('caseWebhooks.colTime')}</TableCell>
                    <TableCell header>{t('caseWebhooks.colCase')}</TableCell>
                    <TableCell header>{t('caseWebhooks.colEvent')}</TableCell>
                    <TableCell header>{t('caseWebhooks.colHttp')}</TableCell>
                  </tr>
                </TableHead>
                <tbody>
                  {deliveries.slice(0, 20).map((d, i) => (
                    <TableRow key={`${d.ts}-${i}`}>
                      <TableCell className="font-mono text-xs">{d.ts || '—'}</TableCell>
                      <TableCell className="font-mono text-xs">{d.case_id || d.caseId || t('caseWebhooks.caseUnavailable')}</TableCell>
                      <TableCell>{mapCaseWebhookEvent(d.event)}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {d.http_status ?? d.status ?? (d.ok ? '200' : t('caseWebhooks.failed'))} · {d.detail || '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
            </Table>
          ) : configured ? (
            <State kind="empty" title={t('caseWebhooks.noDeliveries')} />
          ) : null}

          <article className="mt-4 rounded-lg border border-seam bg-panel p-4" data-testid="webhooks-inbound-status">
            <h2 className="text-base font-semibold text-ink">{t('caseWebhooks.inboundTitle')}</h2>
            <p className="mt-1 text-xs text-ink-slate">{t('caseWebhooks.inboundHonesty')}</p>
            <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.inboundStatus')}</dt>
                <dd className="font-medium text-ink" data-testid="inbound-status">
                  {s.inbound?.status || t('caseWebhooks.inboundNotConfigured')}
                </dd>
              </div>
              <div>
                <dt className="text-ink-slate">{t('caseWebhooks.inboundPath')}</dt>
                <dd className="font-mono text-xs text-ink">{s.inbound?.path || '—'}</dd>
              </div>
            </dl>
            {s.inbound?.detail ? <p className="mt-2 text-xs text-ink-slate">{s.inbound.detail}</p> : null}
          </article>
        </>
      ) : null}

      <Dialog
        open={clearOpen}
        title={t('caseWebhooks.clearTitle')}
        description={t('caseWebhooks.clearBody')}
        confirmLabel={t('caseWebhooks.clearConfirm')}
        cancelLabel={t('caseWebhooks.clearCancel')}
        danger
        onConfirm={() => clearMut.mutate()}
        onClose={() => setClearOpen(false)}
        confirmDisabled={clearMut.isPending}
      />
    </StandardPage>
  )
}
