import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEntitlements } from '@/features/billing/api/useEntitlements.js'
import { addCategoryDomains, clearCategory, getCategories, syncCategoriesToEdge } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { NotLicensed } from '@/components/ksar/NotLicensed.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { CATEGORY_DEFINITIONS, categoryDefaults } from './categoryDefinitions.js'

export default function CategoriesPage() {
  const { t } = useTranslation('protect')
  const { isCategoryBlockingEnabled } = useEntitlements()
  const qc = useQueryClient()
  const toast = useToast()
  const [pendingDisable, setPendingDisable] = useState(null)

  const catsQ = useQuery({
    queryKey: ['admin', 'categories'],
    queryFn: getCategories,
    enabled: isCategoryBlockingEnabled,
  })

  const toggleMut = useMutation({
    mutationFn: async ({ catId, enable }) => {
      if (enable) return addCategoryDomains(catId, categoryDefaults(catId))
      return clearCategory(catId)
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin', 'categories'] }),
    onError: (err) => toast(formatApiError(err)),
  })

  const syncMut = useMutation({
    mutationFn: syncCategoriesToEdge,
    onSuccess: () => {
      toast(t('categories.syncSuccess'))
      qc.invalidateQueries({ queryKey: ['admin', 'categories'] })
    },
  })

  const enabledMap = useMemo(() => {
    const map = new Map()
    for (const row of catsQ.data?.categories ?? []) map.set(row.id, row)
    return map
  }, [catsQ.data])

  if (!isCategoryBlockingEnabled) {
    return <NotLicensed>{t('categories.notLicensedDescription')}</NotLicensed>
  }

  return (
    <div className="flex flex-col gap-5">
      <PageHead
        title={t('categories.pageTitle')}
        subtitle={t('categories.pageSubtitle')}
        actions={
          <Button variant="primary" disabled={syncMut.isPending} onClick={() => syncMut.mutate()}>
            {syncMut.isPending ? t('categories.syncing') : t('categories.syncToEdge')}
          </Button>
        }
      />
      <Notice tone="info" title={t('categories.appliesToEveryone')} />
      {syncMut.isError ? (
        <Notice tone="warning" title={t('categories.syncFailed')}>
          {formatApiError(syncMut.error)}
        </Notice>
      ) : null}
      {toggleMut.isError ? (
        <Notice tone="warning" title={t('categories.updateFailed')}>
          {formatApiError(toggleMut.error)}
        </Notice>
      ) : null}
      {catsQ.isPending ? <State kind="skeleton" /> : null}
      {catsQ.isError ? (
        <State kind="error" title={t('categories.loadError')}>
          {formatApiError(catsQ.error)}
        </State>
      ) : null}
      <div className="grid gap-3 md:grid-cols-2">
        {CATEGORY_DEFINITIONS.map((def) => {
          const row = enabledMap.get(def.id)
          // API contract (sidecar categories/service.py list_categories): `domain_count`, no domain array.
          const count = Number(row?.domain_count ?? 0)
          const on = count > 0
          // A category with no starter list cannot be turned on from here (nothing to block);
          // a box that turned it on before keeps the way to turn it off.
          const noStarter = !on && def.defaults.length === 0
          const catName = t(`categories.definitions.${def.id}.name`)
          return (
            <article key={def.id} className="rounded-lg border border-seam bg-panel p-4">
              <h2 className="text-base font-semibold text-ink">{catName}</h2>
              <p className="mt-1 text-sm text-ink-slate">{t(`categories.definitions.${def.id}.description`)}</p>
              <div className="mt-3 flex items-center justify-between gap-3">
                <Toggle
                  label={on ? t('categories.enabled') : t('categories.disabled')}
                  checked={on}
                  disabled={noStarter || toggleMut.isPending}
                  onChange={(next) => {
                    if (!next) setPendingDisable({ ...def, name: catName })
                    else toggleMut.mutate({ catId: def.id, enable: true })
                  }}
                />
                <span className="text-xs text-ink-slate">{count}</span>
              </div>
              {noStarter ? <p className="mt-2 text-xs text-ink-slate">{t('categories.noStarterList')}</p> : null}
            </article>
          )
        })}
      </div>
      <Dialog
        open={Boolean(pendingDisable)}
        title={t('categories.confirmDisableTitle')}
        description={t('categories.confirmDisableDescription', { name: pendingDisable?.name })}
        danger
        onClose={() => setPendingDisable(null)}
        onConfirm={() => {
          if (pendingDisable) toggleMut.mutate({ catId: pendingDisable.id, enable: false })
          setPendingDisable(null)
        }}
        confirmLabel={t('categories.disable')}
      />
    </div>
  )
}
