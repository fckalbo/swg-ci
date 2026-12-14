import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { useAuth } from '@/app/AuthContext.jsx'
import {
  acceptShadowItRisk,
  addToBlocklist,
  addToWhitelist,
  getShadowItLedger,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { riskScoreBand } from '@/features/reports/lib/riskScore.js'

function tierLabel(tier, t) {
  if (!tier) return t('unapprovedApps.tierUnknown')
  return tier.charAt(0).toUpperCase() + tier.slice(1)
}

function RiskScore({ score }) {
  const { t } = useTranslation('reports')
  const band = riskScoreBand(score)
  if (band === 'unknown') return <span className="text-ink-slate">{t('unapprovedApps.scoreUnknown')}</span>
  return (
    <span className="inline-flex min-w-[2.5rem] justify-center rounded-md border border-seam bg-panel-sunk px-2 py-0.5 font-mono text-xs tabular-nums text-ink">
      {Math.round(Number(score))} · {t(`unapprovedApps.risk_${band}`)}
    </span>
  )
}

export default function UnapprovedAppsPage() {
  const { t } = useTranslation('reports')
  const navigate = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const { canPolicyEdit } = useAuth()
  const { isShadowItEnabled } = useEntitlements()
  const [page, setPage] = useState(1)
  const [pageSize] = useState(25)
  const [acceptHost, setAcceptHost] = useState('')
  const [acceptReason, setAcceptReason] = useState('')
  const [acceptOpen, setAcceptOpen] = useState(false)
  const [actionHost, setActionHost] = useState('')

  const ledgerQ = useQuery({
    queryKey: ['admin', 'shadow-it', 'ledger'],
    queryFn: getShadowItLedger,
    enabled: isShadowItEnabled,
    refetchInterval: 60_000,
  })

  const policyMut = useMutation({
    mutationFn: async ({ host, action }) => (action === 'block' ? addToBlocklist(host) : addToWhitelist(host)),
    onMutate: ({ host }) => setActionHost(host),
    onSettled: () => setActionHost(''),
    onSuccess: (_data, { host, action }) => {
      toast(action === 'block' ? t('unapprovedApps.blockQueued', { host }) : t('unapprovedApps.approveQueued', { host }))
      void qc.invalidateQueries({ queryKey: ['admin', 'whitelist'] })
      void qc.invalidateQueries({ queryKey: ['admin', 'blocklist'] })
    },
  })

  const acceptMut = useMutation({
    mutationFn: async ({ host, reason }) => acceptShadowItRisk({ host, reason, template: 'accept_risk' }),
    onSuccess: (_data, { host }) => {
      toast(t('unapprovedApps.acceptQueued', { host }))
      setAcceptOpen(false)
      setAcceptReason('')
      void qc.invalidateQueries({ queryKey: ['admin', 'shadow-it'] })
    },
  })

  const apps = ledgerQ.data?.apps ?? []
  const windowHint =
    ledgerQ.data?.analysis_window_hours != null
      ? t('unapprovedApps.windowHours', { hours: ledgerQ.data.analysis_window_hours })
      : ledgerQ.data?.honesty || t('unapprovedApps.windowUnknown')

  const peopleTotal = useMemo(() => {
    const total = ledgerQ.data?.unique_people_total ?? ledgerQ.data?.unique_users_total
    return typeof total === 'number' && Number.isFinite(total) ? total : null
  }, [ledgerQ.data])

  const metrics = useMemo(() => {
    const highRisk = apps.filter((row) => Number(row.risk_score) >= 70).length
    return { totalApps: apps.length, highRisk }
  }, [apps])

  const totalPages = Math.max(1, Math.ceil(apps.length / pageSize))
  const pageApps = apps.slice((page - 1) * pageSize, page * pageSize)

  useEffect(() => {
    if (page > totalPages) setPage(totalPages)
  }, [page, totalPages])

  if (!isShadowItEnabled) {
    return (
      <StandardPage title={t('unapprovedApps.title')} subtitle={t('unapprovedApps.subtitle')} honesty={t('unapprovedApps.honesty')}>
        <State
          kind="locked"
          title={t('unapprovedApps.notLicensedTitle')}
          actionLabel={t('unapprovedApps.notLicensedAction')}
          onAction={() => navigate('/settings/licence')}
        >
          {t('unapprovedApps.notLicensedBody')}
        </State>
      </StandardPage>
    )
  }

  return (
    <StandardPage title={t('unapprovedApps.title')} subtitle={t('unapprovedApps.subtitle')} honesty={ledgerQ.data?.honesty || t('unapprovedApps.honesty')}>
      <p className="text-xs text-ink-slate">{windowHint}</p>

      {ledgerQ.isPending ? <State kind="skeleton" title={t('unapprovedApps.loading')} /> : null}
      {ledgerQ.isError ? (
        <State kind="error" title={t('unapprovedApps.loadError')}>
          {formatApiError(ledgerQ.error)}
        </State>
      ) : null}

      {ledgerQ.isSuccess ? (
        <>
          <dl className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-seam bg-panel p-4">
              <dt className="text-xs text-ink-slate">{t('unapprovedApps.metricApps')}</dt>
              <dd className="text-2xl font-semibold tabular-nums text-ink">{metrics.totalApps}</dd>
            </div>
            <div className="rounded-lg border border-seam bg-panel p-4">
              <dt className="text-xs text-ink-slate">{t('unapprovedApps.metricHighRisk')}</dt>
              <dd className="text-2xl font-semibold tabular-nums text-ink">{metrics.highRisk}</dd>
            </div>
            <div className="rounded-lg border border-seam bg-panel p-4">
              <dt className="text-xs text-ink-slate">{t('unapprovedApps.metricPeople')}</dt>
              <dd className="text-2xl font-semibold tabular-nums text-ink">
                {peopleTotal ?? t('unapprovedApps.metricPeopleUnavailable')}
              </dd>
            </div>
          </dl>

          {apps.length === 0 ? (
            <State kind="empty" title={t('unapprovedApps.emptyTitle')}>
              {t('unapprovedApps.emptyBody')}
            </State>
          ) : (
            <Table>
              <TableFrame label={t('unapprovedApps.tableTitle')}>
                <TableHead>
                  <tr>
                    <TableCell header>{t('unapprovedApps.colApp')}</TableCell>
                    <TableCell header>{t('unapprovedApps.colCategory')}</TableCell>
                    <TableCell header>{t('unapprovedApps.colPeople')}</TableCell>
                    <TableCell header>{t('unapprovedApps.colVolume')}</TableCell>
                    <TableCell header>{t('unapprovedApps.colRisk')}</TableCell>
                    {canPolicyEdit ? <TableCell header className="text-end">{t('unapprovedApps.colActions')}</TableCell> : null}
                  </tr>
                </TableHead>
                <tbody>
                  {pageApps.map((row) => {
                    const host = row.host || row.name || '—'
                    return (
                      <TableRow key={host}>
                        <TableCell host>{host}</TableCell>
                        <TableCell>{row.category || tierLabel(row.baseline_tier, t)}</TableCell>
                        <TableCell className="tabular-nums">{row.unique_users ?? '—'}</TableCell>
                        <TableCell className="tabular-nums">{row.hits ?? '—'}</TableCell>
                        <TableCell>
                          <RiskScore score={row.risk_score} />
                        </TableCell>
                        {canPolicyEdit ? (
                          <TableCell className="text-end">
                            <div className="flex flex-wrap justify-end gap-1">
                              <Button size="sm" variant="secondary" disabled={policyMut.isPending && actionHost === host} onClick={() => policyMut.mutate({ host, action: 'sanction' })}>
                                {t('unapprovedApps.approve')}
                              </Button>
                              <Button size="sm" variant="ghost" disabled={policyMut.isPending && actionHost === host} onClick={() => { setAcceptHost(host); setAcceptOpen(true) }}>
                                {t('unapprovedApps.acceptRisk')}
                              </Button>
                              <Button size="sm" variant="danger" disabled={policyMut.isPending && actionHost === host} onClick={() => policyMut.mutate({ host, action: 'block' })}>
                                {t('unapprovedApps.block')}
                              </Button>
                            </div>
                          </TableCell>
                        ) : null}
                      </TableRow>
                    )
                  })}
                </tbody>
              </TableFrame>
              <TablePager
                from={apps.length === 0 ? 0 : (page - 1) * pageSize + 1}
                to={Math.min(page * pageSize, apps.length)}
                total={apps.length}
                onPrevious={page > 1 ? () => setPage((p) => p - 1) : undefined}
                onNext={page < totalPages ? () => setPage((p) => p + 1) : undefined}
              />
            </Table>
          )}
          {policyMut.isError ? <p className="text-sm text-block">{formatApiError(policyMut.error)}</p> : null}
        </>
      ) : null}

      <Dialog
        open={acceptOpen}
        title={t('unapprovedApps.acceptTitle')}
        description={t('unapprovedApps.acceptBody', { host: acceptHost })}
        onClose={() => setAcceptOpen(false)}
        onConfirm={() => acceptMut.mutate({ host: acceptHost, reason: acceptReason.trim() || t('unapprovedApps.acceptDefaultReason') })}
        confirmLabel={t('unapprovedApps.acceptConfirm')}
        confirmDisabled={!acceptReason.trim() || acceptMut.isPending}
      >
        <Field
          id="accept-reason"
          label={t('unapprovedApps.acceptReason')}
          value={acceptReason}
          onChange={(e) => setAcceptReason(e.target.value)}
        />
      </Dialog>
    </StandardPage>
  )
}
