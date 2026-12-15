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

export default function SiemForwardingPage() {
  const { t } = useTranslation('reports')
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

  const saveMut = useMutation({
    mutationFn: async () => {
      const body = { ...form }
      if (!body.webhook_url) delete body.webhook_url
      const { data } = await api.put('/admin/integrations/log-export', body)
      return data
    },
    onSuccess: () => {
      toast(t('siem.saved'))
      void qc.invalidateQueries({ queryKey: ['log-export'] })
    },
  })

  const [testResult, setTestResult] = useState(null)
  const testMut = useMutation({
    mutationFn: async () => (await api.post('/admin/integrations/log-export/test')).data,
    onSuccess: (data) => {
      setTestResult(data)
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

  return (
    <StandardPage title={t('siem.title')} subtitle={t('siem.subtitle')} honesty={t('siem.honesty')}>
      {cfgQ.isPending ? <State kind="skeleton" title={t('siem.loading')} /> : null}
      {cfgQ.isError ? (
        <State kind="error" title={t('siem.loadError')}>
          {formatApiError(cfgQ.error)}
        </State>
      ) : null}

      {circuitOpen && (cfg.destination_type || form.destination_type) === 'webhook' ? (
        <Notice tone="warning" title={t('siem.circuitOpenTitle')}>
          {cfg.last_error || t('siem.circuitOpenBody', { status: cfg.last_http_status ?? '—' })}
        </Notice>
      ) : null}
      {circuitOpen && (cfg.destination_type || form.destination_type) === 'syslog' ? (
        <Notice tone="warning" title={t('siem.sendFailedLocalTitle')}>
          {t('siem.sendFailedLocal', { error: cfg.last_error || '—' })}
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

          <Notice tone="info" title={t('siem.adaptersTitle')}>
            {t('siem.adaptersBody')}
          </Notice>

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
