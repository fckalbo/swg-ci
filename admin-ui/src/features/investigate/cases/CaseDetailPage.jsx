import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Tabs } from '@/components/ksar/Tabs.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { caseSummaryLine } from '../lib/caseSummary.js'

const SOURCE_TABS = ['all', 'proxy', 'dns', 'av', 'dlp', 'email', 'pilot']

async function getCase(id) {
  const { data } = await api.get(`/api/v1/cases/${encodeURIComponent(id)}`)
  return data
}

/** Save the evidence ZIP the server answers (A37: the file itself, not its metadata). */
function downloadZip(filename, data) {
  const blob = data instanceof Blob ? data : new Blob([data], { type: 'application/zip' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

/** @param {{ entries: object[], emptyLabel: string }} props */
function TimelineList({ entries, emptyLabel }) {
  if (!entries?.length) return <p className="text-sm text-ink-slate">{emptyLabel}</p>
  return (
    <ul className="space-y-3 text-sm">
      {entries.map((e, i) => (
        <li key={`${e.ts}-${e.kind}-${i}`} className="border-s-2 border-seam-strong ps-3">
          <div className="font-medium">{e.kind}</div>
          <div className="text-ink-slate">{e.summary}</div>
          {e.host || e.qname ? <MonoText className="text-xs">{e.qname || e.host}</MonoText> : null}
          <MonoText className="text-xs text-ink-faint">{e.ts}</MonoText>
        </li>
      ))}
    </ul>
  )
}

function statusLabel(c, t) {
  const status = String(c?.status || '')
  if (status === 'investigating') {
    const assignee = c.assignee
    if (assignee) return t('cases.statusInvestigatingAssignee', { name: assignee })
    return t('cases.statusInvestigatingNoAssignee')
  }
  return status
}

export default function CaseDetailPage() {
  const { t } = useTranslation('investigate')
  const { caseId } = useParams()
  const queryClient = useQueryClient()
  const toast = useToast()
  const { isAdmin, canCaseAct } = useAuth()
  const [tab, setTab] = useState('all')
  const [falseOpen, setFalseOpen] = useState(false)
  const [falseReason, setFalseReason] = useState('')

  const q = useQuery({
    queryKey: ['investigate', 'cases', caseId],
    queryFn: () => getCase(caseId),
    enabled: Boolean(caseId),
  })

  const patchMut = useMutation({
    mutationFn: async (status) =>
      (await api.patch(`/api/v1/cases/${encodeURIComponent(caseId)}`, { status })).data,
    onSuccess: async () => {
      let webhookActive = false
      try {
        const { data } = await api.get('/api/v1/security/webhooks/status')
        const events = Array.isArray(data?.events) ? data.events : []
        webhookActive = Boolean(
          data?.configured &&
            data?.enabled &&
            data?.status === 'active' &&
            (events.includes('case.escalated') || events.length === 0),
        )
      } catch {
        webhookActive = false
      }
      toast(
        webhookActive
          ? t('cases.investigatingToastWebhook', { id: caseId })
          : t('cases.investigatingToastNoWebhook', { id: caseId }),
      )
      queryClient.invalidateQueries({ queryKey: ['investigate', 'cases'] })
    },
  })

  // A37: through the case PATCH (status + reason, written to the admin trail), not the SOAR action route.
  const falseMut = useMutation({
    mutationFn: async () =>
      (
        await api.patch(`/api/v1/cases/${encodeURIComponent(caseId)}`, {
          status: 'false_positive',
          reason: falseReason.trim(),
        })
      ).data,
    onSuccess: () => {
      toast(t('cases.falseAlarmSaved'))
      setFalseOpen(false)
      setFalseReason('')
      queryClient.invalidateQueries({ queryKey: ['investigate', 'cases', caseId] })
    },
  })

  const exportMut = useMutation({
    mutationFn: async () =>
      (await api.post(`/api/v1/cases/${encodeURIComponent(caseId)}/export`, {}, { responseType: 'blob' })).data,
    onSuccess: (data) => {
      downloadZip(`case-${caseId}.zip`, data)
      toast(t('cases.exportDone'))
    },
    onError: (err) => {
      toast(t('cases.exportError', { detail: formatApiError(err) }))
    },
  })

  const c = q.data?.case
  const oneScreen = c?.one_screen || {}
  const sources = Array.isArray(oneScreen.sources) ? oneScreen.sources : []
  const bySource = c?.timeline_by_source || {}
  const filtered = useMemo(() => {
    if (!c) return []
    if (tab === 'all') return c.timeline || []
    return bySource[tab] || []
  }, [c, tab, bySource])

  const timelineTabs = SOURCE_TABS.map((key) => ({
    id: key,
    label: t(`cases.tabSource.${key}`),
    panel: null,
  }))

  return (
    <div className="flex flex-col gap-5" data-testid="investigate-case-detail">
      <Link to="/cases" className="text-sm text-ink-slate hover:text-ink">
        ← {t('cases.back')}
      </Link>

      {q.isPending ? <State kind="skeleton" /> : null}
      {q.isError ? (
        <State kind="error" title={t('cases.loadError')}>
          {formatApiError(q.error)}
        </State>
      ) : null}

      {c ? (
        <>
          <PageHead title={t('cases.detailTitle')} subtitle={caseSummaryLine(c, t)} />

          <Notice tone="info" title={t('cases.scaffoldTitle')}>
            {t('cases.scaffoldDetail')}{' '}
            <Link to="/data-leaks" className="font-medium text-petrol underline-offset-2 hover:underline">
              {t('cases.openDataLeaks')}
            </Link>
          </Notice>

          <Panel title={t('cases.status')}>
            <p className="text-sm font-medium">{statusLabel(c, t)}</p>
            {canCaseAct ? (
              <div className="mt-3 flex flex-col gap-2">
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    variant="primary"
                    disabled={patchMut.isPending || c.status === 'investigating'}
                    onClick={() => patchMut.mutate('investigating')}
                  >
                    {t('cases.takeCase')}
                  </Button>
                  <Button type="button" variant="secondary" onClick={() => setFalseOpen(true)}>
                    {t('cases.falseAlarm')}
                  </Button>
                  {isAdmin ? (
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={exportMut.isPending}
                      onClick={() => exportMut.mutate()}
                    >
                      {exportMut.isPending ? t('cases.exporting') : t('cases.export')}
                    </Button>
                  ) : null}
                </div>
                {falseMut.isError ? (
                  <State kind="error" title={t('cases.falseAlarmError')}>
                    {formatApiError(falseMut.error)}
                  </State>
                ) : null}
              </div>
            ) : null}
          </Panel>

          <Panel title={t('cases.sourcesTitle')}>
            <p className="mb-3 text-xs text-ink-slate">{t('cases.sourcesHint')}</p>
            {sources.length === 0 ? (
              <p className="text-sm text-ink-slate">{t('cases.sourcesEmpty')}</p>
            ) : (
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {sources.map((s) => (
                  <div key={s.id} className="rounded-md border border-seam bg-panel-sunk px-3 py-2 text-xs">
                    <div className="font-medium">{s.label || s.id}</div>
                    <p className="text-ink-slate">{s.status}</p>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Tabs label={t('cases.timeline')} tabs={timelineTabs} value={tab} onChange={setTab} />
          <TimelineList entries={filtered} emptyLabel={t('cases.timelineEmpty')} />
        </>
      ) : null}

      <Dialog
        open={falseOpen}
        title={t('cases.falseAlarmTitle')}
        description={t('cases.falseAlarmDetail')}
        confirmLabel={t('cases.falseAlarmConfirm')}
        onConfirm={() => falseMut.mutate()}
        onClose={() => setFalseOpen(false)}
        confirmDisabled={!falseReason.trim() || falseMut.isPending}
      >
        <Field
          id="false-reason"
          label={t('cases.falseAlarmReason')}
          value={falseReason}
          onChange={(e) => setFalseReason(e.target.value)}
          maxLength={512}
          required
        />
      </Dialog>
    </div>
  )
}

/** @param {{ title: string, children: import('react').ReactNode }} props */
function Panel({ title, children }) {
  return (
    <section className="rounded-lg border border-seam bg-panel p-4">
      <h2 className="mb-2 text-base font-semibold text-ink">{title}</h2>
      {children}
    </section>
  )
}
