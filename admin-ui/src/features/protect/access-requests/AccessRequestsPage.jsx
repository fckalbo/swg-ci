import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Tabs } from '@/components/ksar/Tabs.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { gateStepsFromCanary } from '@/features/protect/lib/gateSteps.js'
import { api } from '@/shared/lib/api.js'
import {
  approveWildcard,
  getAppeals,
  getWildcardsActive,
  getWildcardsSuggested,
  ignoreWildcard,
  postAppealApprove,
  postAppealDeny,
  removeWildcard,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { formatDateTime } from '@/shared/lib/formatDateTime.js'

function formatWhen(iso) {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString()
  } catch {
    return iso
  }
}

function appealId(row) {
  return row?.appeal_id || row?.id || ''
}

export default function AccessRequestsPage() {
  const { t } = useTranslation('protect')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = searchParams.get('tab') === 'suggested' ? 'suggested' : searchParams.get('tab') === 'approved' ? 'approved' : 'requests'

  const [selectedId, setSelectedId] = useState(null)
  const [pending, setPending] = useState(null)

  const appealsQ = useQuery({
    queryKey: ['admin', 'appeals', 'pending'],
    queryFn: () => getAppeals({ status: 'pending', limit: 200 }),
    refetchInterval: 30_000,
  })
  const suggestedQ = useQuery({
    queryKey: ['admin', 'wildcards', 'suggested'],
    queryFn: getWildcardsSuggested,
    enabled: tab === 'suggested' || tab === 'requests',
  })
  const activeQ = useQuery({
    queryKey: ['admin', 'wildcards', 'active'],
    queryFn: getWildcardsActive,
    enabled: tab === 'approved',
  })

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['admin', 'appeals'] })
    void qc.invalidateQueries({ queryKey: ['admin', 'wildcards'] })
  }

  const approveAppeal = useMutation({ mutationFn: postAppealApprove, onSuccess: invalidate })
  const denyAppeal = useMutation({ mutationFn: postAppealDeny, onSuccess: invalidate })
  const approveWild = useMutation({ mutationFn: approveWildcard, onSuccess: invalidate })
  const ignoreWild = useMutation({
    mutationFn: ignoreWildcard,
    onSuccess: () => {
      setPending(null)
      invalidate()
    },
  })
  const removeWild = useMutation({ mutationFn: removeWildcard, onSuccess: invalidate })

  const appeals = appealsQ.data?.appeals ?? []
  const suggested = suggestedQ.data?.wildcards ?? []
  const active = activeQ.data?.wildcards ?? []

  const selected = useMemo(() => {
    const id = selectedId || appealId(appeals[0])
    return appeals.find((row) => appealId(row) === id) || appeals[0]
  }, [appeals, selectedId])

  const gateQ = useQuery({
    queryKey: ['appeal', 'gate', appealId(selected), selected?.url],
    queryFn: async () => {
      const url = selected?.url
      if (!url) throw new Error('missing url')
      const { data } = await api.post('/admin/classify/test', { url })
      return data
    },
    enabled: tab === 'requests' && canPolicyEdit && Boolean(selected?.url && appealId(selected)),
    staleTime: 60_000,
    retry: false,
  })

  const tabs = [
    { id: 'requests', label: t('access.tabRequests', { count: appeals.length }) },
    { id: 'suggested', label: t('access.tabSuggested', { count: suggested.length }) },
    { id: 'approved', label: t('access.tabApproved') },
  ]

  return (
    <div className="flex flex-col gap-5">
      <PageHead title={t('access.title')} subtitle={t('access.subtitle')} />
      <Notice tone="info" title={t('access.approvalExpiryHonesty')} />
      <Tabs
        label={t('access.title')}
        tabs={tabs}
        value={tab}
        onChange={(id) => {
          const next = new URLSearchParams(searchParams)
          if (id === 'requests') next.delete('tab')
          else next.set('tab', id)
          setSearchParams(next, { replace: true })
        }}
      />

      {tab === 'requests' ? (
        appealsQ.isPending ? (
          <TableSkeleton rows={4} columns={3} />
        ) : appealsQ.isError ? (
          <State kind="error" title={t('access.loadError')}>
            {formatApiError(appealsQ.error)}
          </State>
        ) : appeals.length === 0 ? (
          <State kind="empty" title={t('access.emptyTitle')}>
            {t('access.emptyBody')}
          </State>
        ) : (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
            <Table>
              <TableFrame label={t('access.queueLabel')}>
                <TableHead>
                  <tr>
                    <TableCell header>{t('access.colSite')}</TableCell>
                    <TableCell header>{t('access.colWhen')}</TableCell>
                  </tr>
                </TableHead>
                <tbody>
                  {appeals.map((row) => {
                    const id = appealId(row)
                    const isSelected = appealId(selected) === id
                    return (
                      <TableRow key={id} selected={isSelected}>
                        <TableCell host>
                          <button
                            type="button"
                            className="w-full text-start focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
                            onClick={() => setSelectedId(id)}
                          >
                            <MonoText>{row.url || row.wildcard_pattern}</MonoText>
                          </button>
                        </TableCell>
                        <TableCell>{formatWhen(row.created_at)}</TableCell>
                      </TableRow>
                    )
                  })}
                </tbody>
              </TableFrame>
            </Table>
            <div className="flex flex-col gap-3 rounded-lg border border-seam bg-panel p-4">
              {selected ? (
                <>
                  <h2 className="text-base font-semibold text-ink">{t('access.detailTitle')}</h2>
                  <MonoText>{selected.url}</MonoText>
                  <p className="text-sm text-ink-slate">{selected.reason || selected.message || t('access.noMessage')}</p>
                  {gateQ.isPending ? (
                    <p className="text-sm text-ink-slate">{t('access.gateLoading')}</p>
                  ) : gateQ.isError || !gateQ.data ? (
                    <Notice tone="warning" title={t('access.gateUnavailable')}>
                      {gateQ.isError ? formatApiError(gateQ.error) : t('access.gateUnavailableBody')}
                    </Notice>
                  ) : (
                    <GatePassage label={t('access.gateNow')} steps={gateStepsFromCanary(gateQ.data, t)} />
                  )}
                  <p className="text-xs text-ink-slate">{t('access.caseHonesty')}</p>
                  <Notice tone="info" title={t('access.reasonGap')}>
                    {t('access.reasonGapDetail')}
                  </Notice>
                  {canPolicyEdit ? (
                    <div className="flex flex-wrap gap-2">
                      <Button variant="primary" disabled={approveAppeal.isPending} onClick={() => setPending({ type: 'approve', id: appealId(selected) })}>
                        {t('access.approveSite')}
                      </Button>
                      {selected.wildcard_pattern ? (
                        <Button
                          variant="secondary"
                          disabled={approveWild.isPending}
                          onClick={() => setPending({ type: 'pattern', pattern: selected.wildcard_pattern })}
                        >
                          {t('access.approvePattern')}
                        </Button>
                      ) : null}
                      <Button variant="danger-outline" onClick={() => setPending({ type: 'deny', id: appealId(selected) })}>
                        {t('access.deny')}
                      </Button>
                      <Button
                        variant="ghost"
                        disabled
                        title={t('access.caseTooltip')}
                        aria-label={t('access.caseTooltip')}
                      >
                        {t('access.sendSoc')}
                      </Button>
                    </div>
                  ) : (
                    <Notice tone="viewOnly" title={t('access.readOnly')} />
                  )}
                  <Notice tone="info" title={t('access.notifyGap')}>
                    {t('access.notifyGapDetail')}
                  </Notice>
                </>
              ) : (
                <State kind="empty" title={t('access.pickOne')} />
              )}
            </div>
          </div>
        )
      ) : null}

      {tab === 'suggested' ? (
        suggestedQ.isPending ? (
          <TableSkeleton />
        ) : suggestedQ.isError ? (
          <State kind="error" title={t('access.suggestedLoadError')}>
            {formatApiError(suggestedQ.error)}
          </State>
        ) : suggested.length === 0 ? (
          <State kind="empty" title={t('access.suggestedEmpty')} />
        ) : (
          <>
            <Notice tone="warning" title={t('access.ignoreHonesty')}>
              {t('access.ignoreHonestyDetail')}
            </Notice>
            <Table>
              <TableFrame label={t('access.suggestedTable')}>
                <TableHead>
                  <tr>
                    <TableCell header>{t('access.colPattern')}</TableCell>
                    <TableCell header>{t('access.colActions')}</TableCell>
                  </tr>
                </TableHead>
                <tbody>
                  {suggested.map((pattern) => (
                    <TableRow key={pattern}>
                      <TableCell host>
                        <MonoText>{pattern}</MonoText>
                      </TableCell>
                      <TableCell>
                        {canPolicyEdit ? (
                          <div className="flex gap-2">
                            <Button
                              variant="primary"
                              onClick={() =>
                                approveWild.mutate(pattern, { onSuccess: () => toast(t('access.patternApprovedToast')) })
                              }
                            >
                              {t('access.approvePatternShort')}
                            </Button>
                            <Button variant="danger-outline" onClick={() => setPending({ type: 'ignore', pattern })}>
                              {t('access.ignoreBlock')}
                            </Button>
                          </div>
                        ) : (
                          <Chip tone="neutral">{t('access.readOnly')}</Chip>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
            </Table>
          </>
        )
      ) : null}

      {tab === 'approved' ? (
        activeQ.isPending ? (
          <TableSkeleton />
        ) : activeQ.isError ? (
          <State kind="error" title={t('access.approvedLoadError')}>
            {formatApiError(activeQ.error)}
          </State>
        ) : active.length === 0 ? (
          <State kind="empty" title={t('access.approvedEmpty')} />
        ) : (
          <Table>
            <TableFrame label={t('access.approvedTable')}>
              <TableHead>
                <tr>
                  <TableCell header>{t('access.colPattern')}</TableCell>
                  <TableCell header>{t('access.colApproved')}</TableCell>
                </tr>
              </TableHead>
              <tbody>
                {active.map((pattern) => (
                  <TableRow key={pattern}>
                    <TableCell host>
                      <MonoText>{pattern}</MonoText>
                    </TableCell>
                    <TableCell>
                      {canPolicyEdit ? (
                        <Button variant="ghost" onClick={() => setPending({ type: 'remove', pattern })}>
                          {t('access.removePattern')}
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          </Table>
        )
      ) : null}

      <Dialog
        open={pending?.type === 'deny'}
        title={t('access.denyConfirmTitle')}
        description={t('access.denyConfirmBody')}
        danger
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending?.id) denyAppeal.mutate(pending.id, { onSuccess: () => { toast(t('access.deniedToast')); setPending(null) } })
        }}
        confirmLabel={t('access.deny')}
      />
      <Dialog
        open={pending?.type === 'ignore'}
        title={t('access.ignoreConfirmTitle')}
        description={t('access.ignoreConfirmBody', { pattern: pending?.pattern })}
        danger
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending?.pattern) ignoreWild.mutate(pending.pattern, { onSuccess: () => toast(t('access.ignoredToast')) })
        }}
        confirmLabel={t('access.ignoreBlock')}
      />
      <Dialog
        open={pending?.type === 'approve'}
        title={t('access.approveConfirmTitle')}
        description={t('access.approveConfirmBody')}
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending?.id) {
            approveAppeal.mutate(pending.id, {
              onSuccess: (data) => {
                // expires_at from sidecar/app/admin_appeals.py (rule_expiry.APPEAL_DEFAULT_EXPIRY = 7 days)
                const expiresAt = formatDateTime(data?.expires_at)
                toast(t('access.approvedToast', { expiresAt: expiresAt || data?.expires_at || '—' }))
                setPending(null)
              },
            })
          }
        }}
        confirmLabel={t('access.approveSite')}
      />
      <Dialog
        open={pending?.type === 'pattern'}
        title={t('access.approvePatternConfirmTitle')}
        description={t('access.approvePatternConfirmBody', { pattern: pending?.pattern })}
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending?.pattern) {
            approveWild.mutate(pending.pattern, {
              onSuccess: () => {
                toast(t('access.patternApprovedToast'))
                setPending(null)
              },
            })
          }
        }}
        confirmLabel={t('access.approvePattern')}
      />
      <Dialog
        open={pending?.type === 'remove'}
        title={t('access.removePatternConfirmTitle')}
        description={t('access.removePatternConfirmBody', { pattern: pending?.pattern })}
        danger
        onClose={() => setPending(null)}
        onConfirm={() => {
          if (pending?.pattern) {
            removeWild.mutate(pending.pattern, {
              onSuccess: () => {
                toast(t('access.patternRemovedToast'))
                setPending(null)
              },
            })
          }
        }}
        confirmLabel={t('access.removePattern')}
      />
    </div>
  )
}
