import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { api } from '@/shared/lib/api.js'
import { getEmailConfig, getEmailStatus, putEmailConfig } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { plainVerdictLabel } from '@/features/protect/lib/gateSteps.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { checkEmailLinks } from './lib/checkEmailLinks.js'
import { extractUrlsFromEml } from './lib/extractUrlsFromEml.js'

export default function EmailLinksPage() {
  const { t } = useTranslation('protect')
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = searchParams.get('tab') === 'sources' ? 'sources' : searchParams.get('tab') === 'test' ? 'test' : 'overview'
  const toast = useToast()
  const qc = useQueryClient()

  const statusQ = useQuery({ queryKey: ['admin', 'email', 'status'], queryFn: getEmailStatus, refetchInterval: 30_000 })
  const configQ = useQuery({ queryKey: ['admin', 'email', 'config'], queryFn: getEmailConfig })
  const emitterQ = useQuery({
    queryKey: ['admin', 'integrations', 'email'],
    queryFn: async () => (await api.get('/admin/integrations/email')).data,
  })
  const summaryQ = useQuery({
    queryKey: ['dashboard', 'email-summary', 168],
    queryFn: async () => (await api.get('/api/dashboard/email-summary', { params: { hours: 168 } })).data,
    enabled: tab === 'overview',
  })

  const [configForm, setConfigForm] = useState({ journal_port: '2525', watch_dir: '', quarantine_dir: '' })
  const [configReady, setConfigReady] = useState(false)
  const [emlFile, setEmlFile] = useState(null)
  const [clearOpen, setClearOpen] = useState(false)

  useEffect(() => {
    if (!configQ.data || configReady) return
    setConfigForm({
      journal_port: String(configQ.data.journal_port ?? '2525'),
      watch_dir: configQ.data.watch_dir ?? '',
      quarantine_dir: configQ.data.quarantine_dir ?? '',
    })
    setConfigReady(true)
  }, [configQ.data, configReady])

  const saveMut = useMutation({
    mutationFn: () => putEmailConfig(configForm),
    onSuccess: () => {
      toast(t('email.saveOk'))
      void qc.invalidateQueries({ queryKey: ['admin', 'email', 'config'] })
    },
  })

  const clearMut = useMutation({
    mutationFn: async () => (await api.post('/admin/integrations/email/clear', {})).data,
    onSuccess: () => {
      toast(t('email.disconnectOk'))
      setClearOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin', 'integrations', 'email'] })
    },
  })

  const testMut = useMutation({
    mutationFn: async (file) => {
      const urls = extractUrlsFromEml(await file.arrayBuffer())
      return checkEmailLinks(urls, { post: (path, body) => api.post(path, body), formatError: formatApiError })
    },
  })

  const tabs = [
    { id: 'overview', label: t('email.tabOverview') },
    { id: 'sources', label: t('email.tabSources') },
    { id: 'test', label: t('email.tabTest') },
  ]

  const bypass = statusQ.data?.bypass
  const summary = summaryQ.data
  const unchecked = summary
    ? Math.max(0, (summary.total_url_checks || 0) - (summary.allow || 0) - (summary.block || 0) - (summary.rbi || 0))
    : 0

  return (
    <StandardPage
      title={t('email.title')}
      subtitle={t('email.subtitle')}
      honesty={t('email.honesty')}
      tabs={tabs}
      tab={tab}
      onTab={(id) => {
        const next = new URLSearchParams(searchParams)
        if (id === 'overview') next.delete('tab')
        else next.set('tab', id)
        setSearchParams(next, { replace: true })
      }}
    >
      {bypass?.active ? (
        <Notice tone="warning" title={t('email.bypassTitle')}>
          {t('email.bypassBody', { count: bypass.count ?? 0, reason: bypass.reason ?? '—' })}
        </Notice>
      ) : null}

      {tab === 'overview' ? (
        summaryQ.isPending || statusQ.isPending ? (
          <State kind="skeleton" title={t('email.statsLoading')} />
        ) : summaryQ.isError ? (
          <State kind="error" title={t('email.statsError')}>
            {formatApiError(summaryQ.error)}
          </State>
        ) : !summary?.total_url_checks ? (
          <State kind="empty" title={t('email.statsEmpty')}>
            {t('email.statsEmptyBody')}
          </State>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            <article className="rounded-lg border border-seam bg-panel p-4">
              <h3 className="text-sm font-semibold text-ink">{t('email.statsTitle')}</h3>
              <dl className="mt-3 grid gap-2 text-sm">
                <div className="flex justify-between gap-4">
                  <dt className="text-ink-slate">{t('email.statAllowed')}</dt>
                  <dd className="font-medium tabular-nums text-ink">{summary.allow ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-ink-slate">{t('email.statBlocked')}</dt>
                  <dd className="font-medium tabular-nums text-ink">{summary.block ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-ink-slate">{t('email.statOpenedSafely')}</dt>
                  <dd className="font-medium tabular-nums text-ink">{summary.rbi ?? 0}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-ink-slate">{t('email.statUnchecked')}</dt>
                  <dd className="font-medium tabular-nums text-ink">{unchecked}</dd>
                </div>
              </dl>
            </article>
            <article className="rounded-lg border border-seam bg-panel p-4">
              <h3 className="text-sm font-semibold text-ink">{t('email.topBlockedTitle')}</h3>
              {(summary.top_blocked_domains || []).length ? (
                <ul className="mt-2 list-inside list-disc text-sm text-ink">
                  {(summary.top_blocked_domains || []).slice(0, 8).map((row) => (
                    <li key={row.domain}>
                      {row.domain} ({row.count})
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-sm text-ink-slate">{t('email.topBlockedEmpty')}</p>
              )}
            </article>
          </div>
        )
      ) : null}

      {tab === 'sources' ? (
        <div className="flex flex-col gap-4">
          {statusQ.isError ? (
            <State kind="error" title={t('email.statusError')}>
              {formatApiError(statusQ.error)}
            </State>
          ) : null}
          {configQ.isError ? (
            <State kind="error" title={t('email.configError')}>
              {formatApiError(configQ.error)}
            </State>
          ) : null}
          {configQ.isPending ? (
            <State kind="skeleton" title={t('email.configLoading')} />
          ) : (
            <>
              <Notice tone="info" title={t('email.sourcesJournal')}>
                {t('email.sourcesJournalBody')}
              </Notice>
              <Field
                id="email-port"
                label={t('email.journalPort')}
                value={configForm.journal_port}
                onChange={(e) => setConfigForm((f) => ({ ...f, journal_port: e.target.value }))}
              />
              <Field
                id="email-watch"
                label={t('email.watchDir')}
                value={configForm.watch_dir}
                onChange={(e) => setConfigForm((f) => ({ ...f, watch_dir: e.target.value }))}
              />
              <Field
                id="email-quarantine"
                label={t('email.quarantineDir')}
                value={configForm.quarantine_dir}
                onChange={(e) => setConfigForm((f) => ({ ...f, quarantine_dir: e.target.value }))}
              />
              <Button variant="primary" disabled={saveMut.isPending} onClick={() => saveMut.mutate()}>
                {t('email.saveConfig')}
              </Button>
              {saveMut.isError ? (
                <Notice tone="warning" title={t('email.saveFailed')}>
                  {formatApiError(saveMut.error)}
                </Notice>
              ) : null}
            </>
          )}
          <Notice tone="viewOnly" title={t('email.emitterTitle')}>
            {emitterQ.data?.honesty || t('email.emitterBody')}
          </Notice>
          {emitterQ.isError ? (
            <Notice tone="warning" title={t('email.emitterLoadError')}>
              {formatApiError(emitterQ.error)}
            </Notice>
          ) : null}
          {canEmitterDisconnect(emitterQ.data) ? (
            <Button variant="danger-outline" onClick={() => setClearOpen(true)}>
              {t('email.disconnectEmitter')}
            </Button>
          ) : null}
          <p className="text-sm text-ink-slate">
            {t('email.m365Stub')} · {t('email.googleStub')}
          </p>
        </div>
      ) : null}

      {tab === 'test' ? (
        <div className="flex flex-col gap-4">
          <label className="text-sm text-ink">
            <span className="font-medium">{t('email.testLabel')}</span>
            <input type="file" accept=".eml" className="mt-2 block" onChange={(e) => setEmlFile(e.target.files?.[0] || null)} />
          </label>
          <Button variant="primary" disabled={!emlFile || testMut.isPending} onClick={() => emlFile && testMut.mutate(emlFile)}>
            {t('email.testRun')}
          </Button>
          {testMut.isError ? (
            <State kind="error" title={t('email.testError')}>
              {formatApiError(testMut.error)}
            </State>
          ) : null}
          {testMut.data?.length ? (
            <Table>
              <TableFrame label={t('email.testResults')}>
                <TableHead>
                  <tr>
                    <TableCell header>{t('email.colUrl')}</TableCell>
                    <TableCell header>{t('email.colVerdict')}</TableCell>
                    <TableCell header>{t('email.colScore')}</TableCell>
                  </tr>
                </TableHead>
                <tbody>
                  {testMut.data.map((row) => (
                    <TableRow key={row.url}>
                      <TableCell host>{row.url}</TableCell>
                      <TableCell>
                        {row.error
                          ? t('email.testRowError')
                          : `${plainVerdictLabel(row.verdict, t)}${row.decidedBy && row.decidedBy !== row.verdict ? ` · ${t(`testSite.decidedBy.${row.decidedBy}`, row.decidedBy.replace(/_/g, ' '))}` : ''}`}
                      </TableCell>
                      <TableCell>
                        {row.error?.kind === 'no_verdict'
                          ? t('email.testNoVerdict')
                          : row.error
                            ? row.error.message
                            : row.score ?? '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
            </Table>
          ) : testMut.isSuccess ? (
            <State kind="empty" title={t('email.testEmpty')} />
          ) : (
            <State kind="empty" title={t('email.testEmpty')} />
          )}
        </div>
      ) : null}

      <Dialog
        open={clearOpen}
        title={t('email.disconnectConfirmTitle')}
        description={t('email.disconnectConfirmBody')}
        confirmText={t('email.disconnectConfirmWord')}
        danger
        onClose={() => setClearOpen(false)}
        onConfirm={() => clearMut.mutate()}
        confirmDisabled={clearMut.isPending}
        confirmLabel={clearMut.isPending ? t('email.disconnecting') : t('email.disconnectEmitter')}
      />
    </StandardPage>
  )
}

function canEmitterDisconnect(emitter) {
  if (!emitter) return false
  const state = String(emitter.state || emitter.status || '').toLowerCase()
  return state && state !== 'not_configured' && state !== 'disabled'
}
