import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { useCompileStatus, useEntitlementsBundle } from '@/features/access/accessApi.js'
import { enforceDialogSummary } from '@/features/apps/lib/enforceDialogSummary.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

/** Team enforce / watch-only switch (A7–A8). */
export default function CloudRulesAccessMode() {
  const { t } = useTranslation('apps')
  const { isSuperadmin, canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [confirm, setConfirm] = useState(null)
  const q = useQuery({
    queryKey: ['casb', 'access-mode'],
    queryFn: async () => (await api.get('/api/v1/security/casb/access-mode')).data,
  })
  const bundleQ = useEntitlementsBundle()
  const statusQ = useCompileStatus()

  const summary = useMemo(
    () => enforceDialogSummary(bundleQ.data, statusQ.data),
    [bundleQ.data, statusQ.data],
  )

  const save = useMutation({
    mutationFn: async (mode) => (await api.put('/api/v1/security/casb/access-mode', { mode })).data,
    onSuccess: (_data, mode) => {
      setConfirm(null)
      toast(mode === 'enforce' ? t('rules.modeEnforcedToast') : t('rules.modeWatchToast'))
      void qc.invalidateQueries({ queryKey: ['casb'] })
      void qc.invalidateQueries({ queryKey: ['admin', 'casb'] })
      void qc.invalidateQueries({ queryKey: ['admin', 'access'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  if (q.isPending) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-4" data-testid="cloud-rules-access-mode">
        <State kind="skeleton" title={t('rules.modeLoading')} />
      </section>
    )
  }

  if (q.isError) {
    return (
      <section className="rounded-lg border border-seam bg-panel p-4" data-testid="cloud-rules-access-mode">
        <State kind="error" title={t('rules.modeLoadError')}>
          {formatApiError(q.error)}
        </State>
      </section>
    )
  }

  const d = q.data
  const enforce = d?.mode === 'enforce'

  return (
    <section className="rounded-lg border border-seam bg-panel p-4" data-testid="cloud-rules-access-mode">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h2 className="text-base font-semibold text-ink">{t('rules.modeTitle')}</h2>
        <Chip tone={enforce ? 'allow' : 'neutral'}>{enforce ? t('chrome.enforced') : t('chrome.watchOnly')}</Chip>
      </div>
      <p className="text-sm text-ink-slate">
        {enforce ? t('rules.modeEnforce') : t('rules.modeWatch')}
        {d.source === 'default' ? ` ${t('rules.modeDefault')}` : ''}
      </p>
      {!d.capability_on ? (
        <div className="mt-3">
          <Notice tone="warning" title={t('rules.modeCapabilityOffTitle')}>
            {t('rules.modeCapabilityOffBody')}
          </Notice>
        </div>
      ) : canPolicyEdit && isSuperadmin ? (
        <Button
          type="button"
          variant="secondary"
          className="mt-3"
          disabled={save.isPending}
          onClick={() => setConfirm(enforce ? 'monitor' : 'enforce')}
        >
          {enforce ? t('rules.modeToWatch') : t('rules.modeToEnforce')}
        </Button>
      ) : null}
      <Dialog
        open={confirm != null}
        onClose={() => setConfirm(null)}
        title={confirm === 'enforce' ? t('rules.modeConfirmEnforce') : t('rules.modeConfirmWatch')}
        description={
          confirm === 'enforce'
            ? t('rules.modeConfirmEnforceDetail', {
                blockRules: summary.blockRules,
                grantRules: summary.grantRules,
                casbRules: summary.casbRules,
              })
            : t('rules.modeConfirmWatchDetail')
        }
        onConfirm={() => save.mutate(confirm)}
        confirmLabel={confirm === 'enforce' ? t('rules.modeToEnforce') : t('rules.modeToWatch')}
        confirmDisabled={save.isPending || (confirm === 'enforce' && !d.capability_on)}
      />
    </section>
  )
}
