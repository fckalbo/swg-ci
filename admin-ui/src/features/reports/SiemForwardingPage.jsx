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

// Sent on every save. Everything else the GET returns is a read-only view and is never sent back.
const BASE_FIELDS = [
  'enabled',
  'destination_type',
  'syslog_host',
  'syslog_port',
  'format',
  'include_investigation_cases',
  'include_notifications',
  'batch_size',
  'batch_interval_sec',
]
// W9-1 R3: always sent, as shown. GET already shows what §14.1 gives a destination (a proposal
// for one that does not exist yet), so the record Save creates is exactly what the page showed.
const W9_FIELDS = ['syslog_transport', 'syslog_hostname', 'privacy_user_code', 'privacy_no_url_path', 'privacy_blocks_only']
const PORT_TLS = 6514
const PORT_UDP = 514

function exportPathNotice(path, t) {
  const state = path?.state
  const reason = path?.reason ? String(path.reason) : ''
  if (state === 'exporter_down') return { title: t('siem.exportPathExporterDown'), reason: '' }
  if (state === 'degraded') {
    const closes = Number(path?.closes_in_sec)
    return { title: t('siem.exportPathDegraded'), reason: Number.isFinite(closes) ? `${reason} · ${closes} s` : reason }
  }
  if (state === 'not_ready' || state === 'unknown') {
    return {
      title: t('siem.exportPathNotReady'),
      body: reason === 'lab_no_host_firewall' ? t('siem.exportPathLabNoHostFirewall') : '',
      reason,
    }
  }
  return null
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

  // W9-1: PEM uploads (never filled from the API: it returns fingerprints only) and changed switches.
  const [pem, setPem] = useState({ ca: '', cert: '', key: '' })
  const [clears, setClears] = useState({ ca: false, client: false })

  useEffect(() => {
    if (!cfgQ.data) return
    setForm((f) => ({ ...f, ...cfgQ.data, webhook_url: '' }))
    setPem({ ca: '', cert: '', key: '' })
    setClears({ ca: false, client: false })
  }, [cfgQ.data])

  function setW9(key, value) {
    setForm((f) => ({ ...f, [key]: value }))
  }

  function setDestination(value) {
    setForm((f) => {
      const next = { ...f, destination_type: value }
      // A new syslog destination proposes TLS on 6514 (§14.1); a port the admin typed is kept.
      const proposedTls = cfgQ.data?.syslog_transport_proposed && f.syslog_transport !== 'udp'
      if (value === 'syslog' && proposedTls && Number(f.syslog_port || PORT_UDP) === PORT_UDP) next.syslog_port = PORT_TLS
      return next
    })
  }

  function setTransport(value) {
    setForm((f) => {
      const next = { ...f, syslog_transport: value }
      const port = Number(f.syslog_port || PORT_UDP)
      if (value === 'udp' && port === PORT_TLS) next.syslog_port = PORT_UDP
      if (value === 'tls' && port === PORT_UDP) next.syslog_port = PORT_TLS
      return next
    })
  }

  function saveBody() {
    const body = {}
    for (const k of BASE_FIELDS) if (form[k] !== undefined) body[k] = form[k]
    for (const k of W9_FIELDS) body[k] = form[k]
    body.syslog_transport = form.syslog_transport === 'udp' ? 'udp' : 'tls'
    for (const k of ['privacy_user_code', 'privacy_no_url_path', 'privacy_blocks_only']) body[k] = Boolean(form[k])
    body.syslog_hostname = form.syslog_hostname || 'amastan'
    if (pem.ca.trim()) body.syslog_ca_pem = pem.ca
    else if (clears.ca) body.clear_syslog_ca = true
    if (pem.cert.trim() || pem.key.trim()) {
      body.syslog_client_cert_pem = pem.cert
      body.syslog_client_key_pem = pem.key
    } else if (clears.client) body.clear_syslog_client_cert = true
    return body
  }

  // Round 3: a replaced or cleared URL discards events held for the old destination.
  const [heldDiscarded, setHeldDiscarded] = useState(0)

  const saveMut = useMutation({
    mutationFn: async () => {
      // An empty URL field means "keep the saved URL": the server never sends it back.
      const body = saveBody()
      if (form.webhook_url) body.webhook_url = form.webhook_url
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
      const body = { ...saveBody(), clear_webhook_url: true }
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
    // W9-1 Q-SIEM option 3: under load a TLS 1.3 refusal of the client certificate can surface as
    // write_failed:* instead of tls_client_cert_required. Name it as one cause; keep the raw error.
    String(cfg.last_error || '').startsWith('write_failed') && cfg.syslog_client_cert_fingerprint_sha256
      ? t('siem.writeFailedCertHint')
      : null,
    t('siem.pausedHelp'),
    cfg.queue_scope === 'per_gateway' ? t('siem.queuePerGateway') : t('siem.queueOnAppliance'),
    dropped > 0 ? t('siem.droppedFull', { dropped }) : null,
  ].filter(Boolean)
  const isSyslog = form.destination_type === 'syslog'
  const transport = form.syslog_transport === 'udp' ? 'udp' : 'tls'
  const pathNotice = exportPathNotice(cfg.export_path, t)
  // R3 item 4: "accepted" only from a real Test result of the exporter's worker, over TLS.
  const testedOverTls = testResult?.status === 'ok' && testResult?.transport === 'tls'
  const trustCustom = cfg.syslog_trust ? cfg.syslog_trust === 'custom_ca' : Boolean(cfg.syslog_ca_fingerprint_sha256)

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

      {cfgQ.isSuccess && pathNotice ? (
        <Notice tone="warning" title={pathNotice.title}>
          {pathNotice.body ? <span>{pathNotice.body} </span> : null}
          {pathNotice.reason ? <span className="font-mono text-xs">{pathNotice.reason}</span> : null}
        </Notice>
      ) : null}
      {cfgQ.isSuccess && cfg.privacy_upgrade_notice ? (
        <Notice tone="info" title={t('siem.privacyTitle')}>
          {t('siem.privacyUpgradeBanner')}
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
                  ? transport === 'udp'
                    ? t('siem.receiptNoneUdp')
                    : testedOverTls
                      ? t('siem.receiptTls')
                      : t('siem.receiptTlsNotTested')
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
              onChange={(e) => setDestination(e.target.value)}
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
          {form.destination_type === 'webhook' && cfg.not_encrypted ? (
            <Notice tone="warning" title={t('siem.notEncrypted')} />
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
              <Field
                id="siem-syslog-hostname"
                label={t('siem.syslogHostname')}
                mono
                value={form.syslog_hostname || ''}
                onChange={(e) => setW9('syslog_hostname', e.target.value)}
              />
            </div>
          ) : null}

          {isSyslog ? (
            <div className="flex max-w-xs flex-col gap-1.5">
              <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-transport">
                {t('siem.transport')}
              </label>
              <select
                id="siem-transport"
                className={KSAR_SELECT_CLASS}
                value={transport}
                onChange={(e) => setTransport(e.target.value)}
              >
                <option value="tls">{t('siem.transportTls')}</option>
                <option value="udp">{t('siem.transportUdp')}</option>
              </select>
            </div>
          ) : null}
          {isSyslog && transport === 'udp' ? (
            <Notice tone="warning" title={t('siem.mayLoseEvents')} />
          ) : null}

          {isSyslog && transport === 'tls' ? (
            <section className="flex flex-col gap-3" aria-labelledby="siem-tls-title">
              <dl className="grid gap-3 sm:grid-cols-2">
                <div>
                  <dt id="siem-tls-title" className="text-xs text-ink-slate">
                    {trustCustom ? t('siem.trustedByYourCa') : t('siem.trustedBySystemStore')}
                  </dt>
                  {trustCustom && cfg.syslog_ca_fingerprint_sha256 ? (
                    <dd className="text-sm text-ink">
                      <span className="text-xs text-ink-slate">{t('siem.caFingerprint')} </span>
                      <span className="break-all font-mono text-xs">{cfg.syslog_ca_fingerprint_sha256}</span>
                      {cfg.syslog_ca_subject ? (
                        <span className="block text-xs text-ink-slate">{cfg.syslog_ca_subject}</span>
                      ) : null}
                    </dd>
                  ) : null}
                </div>
                {cfg.syslog_client_cert_fingerprint_sha256 ? (
                  <div>
                    <dt className="text-xs text-ink-slate">{t('siem.clientCert')}</dt>
                    <dd className="text-sm text-ink">
                      <span className="break-all font-mono text-xs">{cfg.syslog_client_cert_fingerprint_sha256}</span>
                      {cfg.syslog_client_key_set ? (
                        <span className="block text-xs text-ink-slate">{t('siem.clientKeySet')}</span>
                      ) : null}
                    </dd>
                  </div>
                ) : null}
              </dl>
              <div className="flex flex-col gap-1.5">
                <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-ca-pem">
                  {t('siem.caUpload')}
                </label>
                <textarea
                  id="siem-ca-pem"
                  className="min-h-20 rounded-md border border-seam bg-panel p-2 font-mono text-xs text-ink"
                  value={pem.ca}
                  onChange={(e) => setPem((p) => ({ ...p, ca: e.target.value }))}
                />
                {trustCustom ? (
                  <div>
                    <Button type="button" variant="ghost" onClick={() => setClears((c) => ({ ...c, ca: true }))}>
                      {t('siem.caRemove')}
                    </Button>
                  </div>
                ) : null}
              </div>
              <div className="flex flex-col gap-1.5">
                <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-client-cert-pem">
                  {t('siem.clientCertUpload')}
                </label>
                <textarea
                  id="siem-client-cert-pem"
                  className="min-h-20 rounded-md border border-seam bg-panel p-2 font-mono text-xs text-ink"
                  value={pem.cert}
                  onChange={(e) => setPem((p) => ({ ...p, cert: e.target.value }))}
                />
                <label className="text-[0.8125rem] font-medium text-ink" htmlFor="siem-client-key-pem">
                  {t('siem.clientKeyUpload')}
                </label>
                <textarea
                  id="siem-client-key-pem"
                  autoComplete="off"
                  spellCheck={false}
                  className="min-h-20 rounded-md border border-seam bg-panel p-2 font-mono text-xs text-ink"
                  value={pem.key}
                  onChange={(e) => setPem((p) => ({ ...p, key: e.target.value }))}
                />
                {cfg.syslog_client_key_set ? (
                  <div>
                    <Button type="button" variant="ghost" onClick={() => setClears((c) => ({ ...c, client: true }))}>
                      {t('siem.clientRemove')}
                    </Button>
                  </div>
                ) : null}
              </div>
            </section>
          ) : null}

          {form.destination_type === 'webhook' || isSyslog ? (
            <section className="flex flex-col gap-2" aria-labelledby="siem-privacy-title">
              <h3 id="siem-privacy-title" className="text-sm font-medium text-ink">
                {t('siem.privacyTitle')}
              </h3>
              <Toggle
                id="siem-privacy-user-code"
                label={t('siem.privacyUserCode')}
                checked={Boolean(form.privacy_user_code)}
                onChange={(checked) => setW9('privacy_user_code', checked)}
              />
              <p className="text-xs text-ink-slate">{t('siem.privacyUserCodeHint')}</p>
              <Toggle
                id="siem-privacy-no-url-path"
                label={t('siem.privacyNoUrlPath')}
                checked={Boolean(form.privacy_no_url_path)}
                onChange={(checked) => setW9('privacy_no_url_path', checked)}
              />
              <p className="text-xs text-ink-slate">{t('siem.privacyNoUrlPathHint')}</p>
              <Toggle
                id="siem-privacy-blocks-only"
                label={t('siem.privacyBlocksOnly')}
                checked={Boolean(form.privacy_blocks_only)}
                onChange={(checked) => setW9('privacy_blocks_only', checked)}
              />
              <p className="text-xs text-ink-slate">{t('siem.privacyBlocksOnlyHint')}</p>
            </section>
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
