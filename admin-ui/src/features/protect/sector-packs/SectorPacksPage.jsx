import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { mapPackDryRunResponse, packCatalogStatus } from '@/features/protect/lib/packDryRun.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { packConflictHost, packConflictLabel } from '@/features/protect/lib/packConflict.js'

export default function SectorPacksPage() {
  const { t } = useTranslation('protect')
  const qc = useQueryClient()
  const toast = useToast()
  const [previewRaw, setPreviewRaw] = useState(null)
  const [previewPack, setPreviewPack] = useState(null)
  const [applyPack, setApplyPack] = useState(null)
  const [confirmRemoves, setConfirmRemoves] = useState(false)

  const packsQ = useQuery({
    queryKey: ['admin', 'packs'],
    queryFn: async () => (await api.get('/api/v1/policy/packs')).data,
  })

  const dryRun = useMutation({
    mutationFn: async (name) =>
      (await api.post(`/api/v1/policy/import-pack/${encodeURIComponent(name)}?dry_run=true`)).data,
    onSuccess: (data, name) => {
      setPreviewRaw(data)
      setPreviewPack(name)
      const mapped = mapPackDryRunResponse(data)
      if (mapped.requiresConfirmRemoves) setConfirmRemoves(true)
    },
  })

  const apply = useMutation({
    mutationFn: async ({ name, confirmRemoves: cr }) =>
      (
        await api.post(
          `/api/v1/policy/import-pack/${encodeURIComponent(name)}?confirm_removes=${cr ? 'true' : 'false'}`,
        )
      ).data,
    onSuccess: () => {
      toast(t('packs.applyOk'))
      setPreviewRaw(null)
      setPreviewPack(null)
      setApplyPack(null)
      setConfirmRemoves(false)
      qc.invalidateQueries({ queryKey: ['admin', 'packs'] })
    },
  })

  const configured = packsQ.data?.configured
  const enabled = configured !== false && Boolean(packsQ.data?.ff_policy_packs_enabled ?? configured)
  const catalog = packsQ.data?.catalog || []
  const history = packsQ.data?.items || []
  const dry = previewRaw ? mapPackDryRunResponse(previewRaw) : null
  const { appliedCount, featureOff } = packCatalogStatus(history, configured)

  const applyNeedsRemoves = useMemo(() => {
    if (!applyPack || previewPack !== applyPack || !dry) return false
    return dry.requiresConfirmRemoves
  }, [applyPack, previewPack, dry])

  useEffect(() => {
    if (applyPack && applyNeedsRemoves) setConfirmRemoves(true)
  }, [applyPack, applyNeedsRemoves])

  return (
    <div className="flex flex-col gap-5">
      <PageHead title={t('packs.title')} subtitle={t('packs.subtitle')} />
      <Notice tone="warning" title={t('packs.notCasbTitle')}>
        {t('packs.notCasbBody')}
      </Notice>
      {packsQ.isPending ? (
        <TableSkeleton />
      ) : packsQ.isError ? (
        <State kind="error" title={t('packs.loadError')}>
          {formatApiError(packsQ.error)}
        </State>
      ) : (
        <>
          {featureOff ? (
            <Notice tone="info" title={t('packs.offTitle')}>
              {t('packs.offBody')}
            </Notice>
          ) : null}
          {appliedCount > 0 ? (
            <Notice tone="info" title={t('packs.statusTitle')}>
              {t('packs.statusApplied', { count: appliedCount })}
            </Notice>
          ) : null}
          <Table>
            <TableFrame label={t('packs.catalogTitle')}>
              <TableHead>
                <tr>
                  <TableCell header>{t('packs.colName')}</TableCell>
                  <TableCell header>{t('packs.colRules')}</TableCell>
                  <TableCell header>{t('packs.colActions')}</TableCell>
                </tr>
              </TableHead>
              <tbody>
                {catalog.map((c) => (
                  <TableRow key={c.name}>
                    <TableCell>
                      <div className="font-medium text-ink">{c.name}</div>
                      <div className="text-xs text-ink-slate">{c.description}</div>
                    </TableCell>
                    <TableCell>{c.rule_count ?? 0}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          variant="secondary"
                          disabled={!enabled || !c.available || dryRun.isPending}
                          onClick={() => dryRun.mutate(c.name)}
                        >
                          {t('packs.dryRun')}
                        </Button>
                        <Button variant="primary" disabled={!enabled || !c.available} onClick={() => setApplyPack(c.name)}>
                          {t('packs.apply')}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          </Table>
        </>
      )}
      {dryRun.isError ? (
        <Notice tone="warning" title={t('packs.dryRunError')}>
          {formatApiError(dryRun.error)}
        </Notice>
      ) : null}
      {dry ? (
        <div className="flex flex-col gap-3 rounded-lg border border-seam bg-panel p-4">
          <h3 className="text-sm font-semibold text-ink">{t('packs.previewTitle', { name: previewPack })}</h3>
          <dl className="grid gap-2 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-ink-slate">{t('packs.rulesPlanned')}</dt>
              <dd className="font-medium tabular-nums">{dry.rulesPlanned}</dd>
            </div>
            <div>
              <dt className="text-ink-slate">{t('packs.deltaAdds')}</dt>
              <dd className="font-medium tabular-nums">{dry.addCount}</dd>
            </div>
            <div>
              <dt className="text-ink-slate">{t('packs.deltaUpdates')}</dt>
              <dd className="font-medium tabular-nums">{dry.updateCount}</dd>
            </div>
            <div>
              <dt className="text-ink-slate">{t('packs.deltaUnchanged')}</dt>
              <dd className="font-medium tabular-nums">{dry.unchangedCount}</dd>
            </div>
            <div>
              <dt className="text-ink-slate">{t('packs.deltaRemoves')}</dt>
              <dd className="font-medium tabular-nums">{dry.removesCount}</dd>
            </div>
          </dl>
          {dry.allowlistConflicts.length ? (
            <div>
              <p className="text-sm font-medium text-ink">{t('packs.allowlistConflictsTitle')}</p>
              <ul className="mt-1 list-inside list-disc text-sm text-ink">
                {dry.allowlistConflicts.map((row, i) => (
                  <li key={(packConflictHost(row) || packConflictLabel(row)) + i}>
                    <MonoText>{packConflictLabel(row)}</MonoText>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-sm text-ink-slate">{t('packs.allowlistConflictsEmpty')}</p>
          )}
          {dry.honesty ? <p className="text-xs text-ink-slate">{dry.honesty}</p> : null}
        </div>
      ) : null}
      {!packsQ.isPending && !packsQ.isError ? (
        history.length ? (
          <Table>
            <TableFrame label={t('packs.historyTitle')}>
              <tbody>
                {history.map((row) => (
                  <TableRow key={row.pack_id || row.imported_at}>
                    <TableCell>{row.pack_id || row.name}</TableCell>
                    <TableCell>{row.imported_at || '—'}</TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
          </Table>
        ) : (
          <State kind="empty" title={t('packs.historyEmpty')} />
        )
      ) : null}
      {apply.isError ? (
        <Notice tone="warning" title={t('packs.applyError')}>
          {formatApiError(apply.error)}
        </Notice>
      ) : null}
      <Dialog
        open={Boolean(applyPack)}
        title={t('packs.applyConfirmTitle')}
        description={t('packs.applyConfirmBody', { name: applyPack })}
        onClose={() => {
          setApplyPack(null)
          setConfirmRemoves(Boolean(dry?.requiresConfirmRemoves))
        }}
        onConfirm={() => applyPack && apply.mutate({ name: applyPack, confirmRemoves })}
        confirmDisabled={apply.isPending || (applyNeedsRemoves && !confirmRemoves)}
        confirmLabel={apply.isPending ? t('packs.applying') : t('packs.apply')}
      >
        {applyNeedsRemoves ? (
          <label className="mt-3 flex items-center gap-2 text-sm text-ink">
            <input type="checkbox" checked={confirmRemoves} onChange={(e) => setConfirmRemoves(e.target.checked)} />
            {t('packs.confirmRemoves')}
          </label>
        ) : (
          <label className="mt-3 flex items-center gap-2 text-sm text-ink">
            <input type="checkbox" checked={confirmRemoves} onChange={(e) => setConfirmRemoves(e.target.checked)} />
            {t('packs.confirmRemovesOptional')}
          </label>
        )}
      </Dialog>
    </div>
  )
}
