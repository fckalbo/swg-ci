import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { ConfirmActionDialog } from '@/components/ConfirmActionDialog.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { aiGuardKeys, getHonestyStatus, patchAiTool, useAiTools } from '../api.js'
import { coverageKey, coverageTone, formatToday, guardDownFrom } from '../lib/coverage.js'

const HONESTY_POLL_MS = 30_000

const RISK_NOTES = ['trains_on_data', 'data_location', 'company_plan', 'tenant_header']
const FIELDS = [
  { field: 'mode', col: 'mode', values: ['allow', 'check', 'block'], group: 'mode' },
  { field: 'fail_mode', col: 'failMode', values: ['open', 'closed'], group: 'failMode' },
  { field: 'warn_level', col: 'warn', values: ['record', 'block'], group: 'warn' },
  { field: 'cannot_check', col: 'cannot', values: ['block', 'record'], group: 'cannot' },
]
const selectClass =
  'min-h-9 rounded-md border border-seam-strong bg-panel px-2 py-1 text-[0.8125rem] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-petrol'

/** @param {{ error: any }} err */
function isStale(error) {
  return error?.response?.status === 409 && error?.response?.data?.detail?.code === 'stale_revision'
}

function RiskNotes({ risk, t }) {
  if (!risk) return <span className="text-ink-slate">{t('ai.tools.risk.none')}</span>
  return (
    <div className="flex flex-col gap-1 text-xs">
      {RISK_NOTES.map((k) => (
        <div key={k}>
          <span className="font-medium text-ink">{t(`ai.tools.risk.${k}`)}: </span>
          {risk[k]}
        </div>
      ))}
      <div className="text-ink-slate">
        {t('ai.tools.risk.asOf', { date: risk.as_of })} ·{' '}
        <a href={risk.source} target="_blank" rel="noopener noreferrer" className="underline">
          {t('ai.tools.risk.source')}
        </a>
      </div>
    </div>
  )
}

export default function AiToolsPage() {
  const { t } = useTranslation()
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const toolsQ = useAiTools()
  // The guard's own rows (the same query the Proof page reads): while it is not answering, no chip reads checked.
  const honestyQ = useQuery({ queryKey: ['admin', 'honesty', 'status'], queryFn: getHonestyStatus,
    refetchInterval: HONESTY_POLL_MS })
  const guardDown = guardDownFrom(honestyQ.data)
  const [pending, setPending] = useState(null)
  const revision = toolsQ.data?.revision
  const apps = toolsQ.data?.apps ?? []

  const save = useMutation({
    mutationFn: ({ app, field, value }) => patchAiTool(app.id, { revision, [field]: value }),
    onSuccess: () => qc.invalidateQueries({ queryKey: aiGuardKeys.tools }),
    onError: (error) => {
      void qc.invalidateQueries({ queryKey: aiGuardKeys.tools })
      toast(isStale(error) ? t('ai.tools.stale') : `${t('ai.tools.saveFailed')} ${formatApiError(error)}`)
    },
  })

  function change(app, field, value) {
    if (value === app[field]) return
    const asks = (field === 'mode' && value === 'block') || (field === 'fail_mode' && value === 'closed')
    if (asks) setPending({ app, field, value })
    else save.mutate({ app, field, value })
  }

  return (
    <StandardPage title={t('ai.tools.title')} subtitle={t('ai.tools.subtitle')} honesty={t('ai.tools.honesty')}>
      {guardDown ? (
        <div role="alert" className="rounded-lg border border-seam-strong bg-panel-sunk px-4 py-3 text-[0.8125rem] font-medium text-ink">
          {t('ai.tools.guardDown')}
        </div>
      ) : null}
      {toolsQ.isPending ? <TableSkeleton columns={8} label={t('ai.tools.loading')} /> : null}
      {toolsQ.isError ? (
        <State kind="error" title={t('ai.tools.loadError')} onAction={() => toolsQ.refetch()}>
          {formatApiError(toolsQ.error)}
        </State>
      ) : null}

      {apps.length > 0 ? (
        <Table>
          <TableFrame label={t('ai.tools.tableLabel')}>
            <TableHead>
              <tr>
                <TableCell header>{t('ai.tools.col.tool')}</TableCell>
                {FIELDS.map((f) => (
                  <TableCell header key={f.field}>{t(`ai.tools.col.${f.col}`)}</TableCell>
                ))}
                <TableCell header>{t('ai.tools.col.coverage')}</TableCell>
                <TableCell header>{t('ai.tools.col.today')}</TableCell>
                <TableCell header>{t('ai.tools.col.risk')}</TableCell>
              </tr>
            </TableHead>
            <tbody>
              {apps.map((app) => {
                const cov = coverageKey(app, guardDown)
                const today = app.today ?? {}
                return (
                  <TableRow key={app.id}>
                    <TableCell>
                      <div className="font-medium text-ink">{app.name}</div>
                      <div className="text-xs text-ink-slate">{t(`ai.tools.class.${app.class}`, { defaultValue: app.class })}</div>
                    </TableCell>
                    {FIELDS.map((f) => (
                      <TableCell key={f.field}>
                        {canPolicyEdit ? (
                          <select
                            className={selectClass}
                            aria-label={`${t(`ai.tools.col.${f.col}`)}: ${app.name}`}
                            value={app[f.field] ?? ''}
                            disabled={save.isPending}
                            onChange={(e) => change(app, f.field, e.target.value)}
                          >
                            {f.values.map((v) => (
                              <option key={v} value={v}>{t(`ai.tools.${f.group}.${v}`)}</option>
                            ))}
                          </select>
                        ) : (
                          t(`ai.tools.${f.group}.${app[f.field]}`, { defaultValue: String(app[f.field] ?? '—') })
                        )}
                      </TableCell>
                    ))}
                    <TableCell>
                      <Chip tone={coverageTone(cov)}>{t(`ai.tools.coverage.${cov}`)}</Chip>
                    </TableCell>
                    <TableCell className="tabular-nums">
                      <div>{formatToday(today.checked, today.capped)} {t('ai.tools.today.checked')}</div>
                      <div>{formatToday(today.blocked, today.capped)} {t('ai.tools.today.stopped')}</div>
                      <div>{formatToday(today.recorded, today.capped)} {t('ai.tools.today.recorded')}</div>
                    </TableCell>
                    <TableCell>
                      <RiskNotes risk={app.risk} t={t} />
                    </TableCell>
                  </TableRow>
                )
              })}
            </tbody>
          </TableFrame>
        </Table>
      ) : null}

      <section className="rounded-lg border border-seam bg-panel px-4 py-3" aria-label={t('ai.tools.limits.title')}>
        <h2 className="text-sm font-semibold text-ink">{t('ai.tools.limits.title')}</h2>
        <ul className="mt-1 list-disc ps-5 text-[0.8125rem] text-ink-slate">
          <li>{t('ai.tools.limits.one')}</li>
          <li>{t('ai.tools.limits.two')}</li>
          <li>{t('ai.tools.limits.three')}</li>
        </ul>
      </section>

      <Link to="/data-leaks?channel=ai_prompt" className="text-sm font-medium text-petrol underline">
        {t('ai.tools.dataLeaksLink')}
      </Link>

      <ConfirmActionDialog
        open={Boolean(pending)}
        onOpenChange={(open) => {
          if (!open) setPending(null)
        }}
        title={
          pending?.field !== 'mode'
            ? t('ai.tools.confirm.refuse', { tool: pending?.app.name })
            : pending?.app.inspected === false
              ? t('ai.tools.confirm.blockNotInspected', { tool: pending?.app.name })
              : t('ai.tools.confirm.block', { tool: pending?.app.name })
        }
        confirmLabel={pending?.field === 'mode' ? t('ai.tools.confirm.blockCta') : t('ai.tools.confirm.refuseCta')}
        isPending={save.isPending}
        onConfirm={() => {
          const p = pending
          setPending(null)
          if (p) save.mutate(p)
        }}
      />
    </StandardPage>
  )
}
