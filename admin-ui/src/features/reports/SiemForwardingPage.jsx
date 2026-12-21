import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { KSAR_SELECT_CLASS } from '@/features/reports/lib/selectClass.js'

/** "10:05" today, "10:05, 20 Dec 2026" on another day. */
function pausedTime(iso, locale) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  const time = d.toLocaleTimeString(locale || undefined, { hour: '2-digit', minute: '2-digit' })
  const sameDay = d.toDateString() === new Date().toDateString()
  return sameDay ? time : `${time}, ${d.toLocaleDateString(locale || undefined, { dateStyle: 'medium' })}`
}

export default function SiemForwardingPage() {
  const { t, i18n } = useTranslation('reports')
  const qc = useQueryClient()
  const toast = useToast()
  const [form, setForm] = useState({
    enabled: false,
    destination_type: 'none',
    webhook_url: '',
    syslog_host: '',
    syslog_port: 514,
    format: 'json',
    include_investigation_cases: true,
    include_notifications: true,
  })

  const cfgQ = useQuery({
    queryKey: ['log-export'],
    queryFn: async () => (await api.get('/admin/integrations/log-export')).data,
  })

  useEffect(() => {
    if (!cfgQ.data) return
    setForm((f) => ({ ...f, ...cfgQ.data, webhook_url: '' }))
  }, [cfgQ.data])

  // Round 3: a replaced or cleared URL discards events held for the old destination.
  const [heldDiscarded, setHeldDiscarded] = useState(0)

  const saveMut = useMutation({
    mutationFn: async () => {
      // An empty URL field means "keep the saved URL": the server never sends it back.
      const body = { ...form }
      if (!body.webhook_url) delete body.webhook_url
      const { data } = await api.put('/admin/integrations/log-export', body)
      return data
    },
    onSuccess: (data) => {
      setHeldDiscarded(Number(data?.held_discarded) || 0)
      toast(t('siem.saved'))
      void qc.invalidateQueries({ queryKey: ['log-export'] })
    },
  })

  const clearUrlMut = useMutation({
    mutationFn: async () => {
      const body = { ...form, clear_webhook_url: true }
      delete body.webhook_url
      const { data } = await api.put('/admin/integrations/log-export', body)
      return data
    },
    onSuccess: (data) => {
      setHeldDiscarded(Number(data?.held_discarded) || 0)
      toast(t('siem.urlRemoved'))
      void qc.invalidateQueries({ queryKey: ['log-export'] })
    },
  })

  const [testResult, setTestResult] = useState(null)
  const testMut = useMutation({
    mutationFn: async () => (await api.post('/admin/integrations/log-export/test')).data,
    onSuccess: (data) => {
      setTestResult(data)
      void qc.invalidateQueries({ queryKey: ['log-export'] })
      if (data?.status === 'ok' || data?.status === 'sent') toast(data.message || t('siem.testOk'))
      else toast(data?.message || t('siem.testNotSent', { reason: data?.detail || data?.message || '—' }))
    },
    onError: (err) => {
      setTestResult({ status: 'error', message: formatApiError(err) })
      toast(formatApiError(err))
    },
  })

  async function downloadSample() {
    const { data } = await api.get('/admin/integrations/log-export/sample-payload', { responseType: 'blob' })
    const url = URL.createObjectURL(data)
    const a = document.createElement('a')
    a.href = url
    a.download = 'swg-siem-sample.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  const cfg = cfgQ.data || {}
  const circuitOpen = cfg.circuit_state === 'open'
  const waiting = Number(cfg.waiting_count) || 0
  const dropped = Number(cfg.dropped_total) || 0
  const pausedLines = [
    `${t('siem.pausedSince', { time: pausedTime(cfg.circuit_opened_at, i18n.language) })} · ${
      waiting === 1 ? t('siem.waitingOne') : t('siem.waitingMany', { waiting })
    }`,
    cfg.circuit_next_retry_at ? t('siem.nextTry', { time: pausedTime(cfg.circuit_next_retry_at, i18n.language) }) : null,
    cfg.last_error ? t('siem.lastError', { error: cfg.last_error }) : null,
    t('siem.pausedHelp'),
    cfg.queue_scope === 'per_gateway' ? t('siem.queuePerGateway') : t('siem.queueOnAppliance'),
    dropped > 0 ? t('siem.droppedFull', { dropped }) : null,
  ].filter(Boolean)

  return (
    <StandardPage title={t('siem.title')} subtitle={t('siem.subtitle')} honesty={t('siem.honesty')}>
      {cfgQ.isPending ? <State kind="skeleton" title={t('siem.loading')} /> : null}
      {cfgQ.isError ? (
        <State kind="error" title={t('siem.loadError')}>
          {formatApiError(cfgQ.error)}
        </State>
      ) : null}

      {heldDiscarded > 0 ? (
        <Notice tone="warning" title={t('siem.heldDiscardedTitle')}>
          {heldDiscarded === 1
            ? t('siem.heldDiscardedOne')
            : t('siem.heldDiscardedMany', { discarded: heldDiscarded })}
        </Notice>
      ) : null}
      {circuitOpen ? (
        <Notice
          tone="warning"
          title={
            (cfg.destination_type || form.destination_type) === 'syslog'
              ? t('siem.sendFailedLocalTitle')
              : t('siem.circuitOpenTitle')
          }
        >
          {pausedLines.join(' ')}
        </Notice>
      ) : null}

      {cfgQ.isSuccess ? (
        <article className="flex flex-col gap-4 rounded-lg border border-seam bg-panel p-4">
          <dl className="grid gap-3 sm:grid-cols-2">
            <div>
              <dt className="text-xs text-ink-slate">
                {form.destination_type === 'syslog' ? t('siem.lastSent') : t('siem.lastDelivery')}
              </dt>
              <dd className="text-sm font-medium text-ink">{cfg.last_delivery_at || t('siem.never')}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-slate">
                {form.destination_type === 'syslog' ? t('siem.receipt') : t('siem.lastResult')}
              </dt>
              <dd className="text-sm font-medium text-ink">
                {form.destination_type === 'syslog'
                  ? t('siem.receiptNoneUdp')
                  : cfg.last_delivery_ok == null
                    ? '—'
                    : cfg.last_delivery_ok
                      ? t('siem.ok')
                      : t('siem.failed')}
              </dd>
            </div>
          </dl>

          <Toggle
            id="siem-enabled"
            label={t('siem.enableExport')}
            checked={form.enabled}
            onChange={(checked) => setForm((f) => ({ ...f, enabled: checked }))}
          />
          <Toggle
            id="siem-cases"
            label={t('siem.includeCases')}
            checked={Boolean(form.include_investigation_cases)}
            onChange={(checked) => setForm((f) => ({ ...f, include_investigation_cases: checked }))}
          />
          <Toggle
            id="siem-notifications"
            label={t('siem.includeNotifications')}
            checked={form.include_notifications !== false}
            onChange={(checked) => setForm((f) => ({ ...f, include_notifications: checked }))}
          />

          <div className="flex max-w-xs flex-col gap-1.5">
            <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-destination">
              {t('siem.destination')}
            </label>
            <select
              id="siem-destination"
              className={KSAR_SELECT_CLASS}
              value={form.destination_type}
              onChange={(e) => setForm((f) => ({ ...f, destination_type: e.target.value }))}
            >
              <option value="none">{t('siem.destinationNone')}</option>
              <option value="webhook">{t('siem.destinationWebhook')}</option>
              <option value="syslog">{t('siem.destinationSyslog')}</option>
            </select>
          </div>

          {form.destination_type === 'webhook' ? (
            <Field
              id="siem-webhook-url"
              label={t('siem.webhookUrl')}
              placeholder={t('siem.webhookPlaceholder')}
              value={form.webhook_url}
              onChange={(e) => setForm((f) => ({ ...f, webhook_url: e.target.value }))}
              hint={cfg.webhook_url_masked ? t('siem.webhookMasked', { masked: cfg.webhook_url_masked }) : undefined}
            />
          ) : null}
          {form.destination_type === 'webhook' && cfg.webhook_url_set ? (
            <div>
              <Button
                type="button"
                variant="ghost"
                disabled={clearUrlMut.isPending}
                onClick={() => clearUrlMut.mutate()}
              >
                {t('siem.removeUrl')}
              </Button>
            </div>
          ) : null}

          {form.destination_type === 'syslog' ? (
            <div className="flex flex-wrap gap-4">
              <Field
                id="siem-syslog-host"
                label={t('siem.syslogHost')}
                mono
                value={form.syslog_host || ''}
                onChange={(e) => setForm((f) => ({ ...f, syslog_host: e.target.value }))}
              />
              <Field
                id="siem-syslog-port"
                label={t('siem.syslogPort')}
                type="number"
                value={String(form.syslog_port || 514)}
                onChange={(e) => setForm((f) => ({ ...f, syslog_port: Number(e.target.value) || 514 }))}
              />
            </div>
          ) : null}

          {form.destination_type === 'webhook' ? (
            <p className="text-sm text-ink-slate">{t('siem.webhookJsonOnly')}</p>
          ) : (
            <div className="flex max-w-xs flex-col gap-1.5">
              <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-format">
                {t('siem.format')}
              </label>
              <select
                id="siem-format"
                className={KSAR_SELECT_CLASS}
                value={form.format || 'json'}
                onChange={(e) => setForm((f) => ({ ...f, format: e.target.value }))}
              >
                <option value="json">JSON</option>
                <option value="cef">CEF</option>
                <option value="leef">LEEF</option>
              </select>
            </div>
          )}

          <Notice tone="info" title={t('siem.adaptersTitle')}>
            {t('siem.adaptersBody')}
          </Notice>

          {form.destination_type === 'webhook' || form.destination_type === 'syslog' ? (
            <p className="text-sm text-ink-slate" data-testid="siem-test-note">
              {form.destination_type === 'webhook' ? t('siem.testNoteWebhook') : t('siem.testNoteSyslog')}
            </p>
          ) : null}
          <div className="flex flex-wrap gap-2">
            <Button type="button" disabled={saveMut.isPending} onClick={() => saveMut.mutate()}>
              {t('siem.save')}
            </Button>
            <Button type="button" variant="secondary" disabled={testMut.isPending} onClick={() => testMut.mutate()}>
              {t('siem.sendTest')}
            </Button>
            <Button type="button" variant="ghost" onClick={downloadSample}>
              {t('siem.samplePayload')}
            </Button>
          </div>
          {saveMut.isError ? <p className="text-sm text-block">{formatApiError(saveMut.error)}</p> : null}
          {clearUrlMut.isError ? <p className="text-sm text-block">{formatApiError(clearUrlMut.error)}</p> : null}
          {testResult ? (
            <Notice
              tone={testResult.status === 'ok' || testResult.status === 'sent' ? 'info' : 'warning'}
              title={
                testResult.status === 'ok' || testResult.status === 'sent'
                  ? t('siem.testOk')
                  : t('siem.testNotSent', { reason: testResult.message || testResult.detail || '—' })
              }
            >
              {testResult.status_code != null ? `HTTP ${testResult.status_code}` : null}
              {testResult.line_preview ? (
                <pre className="mt-2 max-h-24 overflow-auto font-mono text-xs">{testResult.line_preview}</pre>
              ) : null}
            </Notice>
          ) : null}
        </article>
      ) : null}
    </StandardPage>
  )
}
