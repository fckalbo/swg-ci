import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { deleteCasbAppRule } from '@/features/access/accessApi.js'
import { casbActionChipTone, casbActionLabelKey } from '@/features/apps/lib/casbRuleForm.js'
import { AddCloudRuleDialog, submitCloudRule } from '@/features/apps/rules/AddCloudRuleDialog.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { LicensedCloudAppsGate } from '@/features/apps/components/LicensedCloudAppsGate.jsx'
import CloudRulesAccessMode from '@/features/apps/rules/CloudRulesAccessMode.jsx'

export default function CloudRulesPage() {
  const { t } = useTranslation('apps')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const readOnly = !canPolicyEdit

  const [addOpen, setAddOpen] = useState(false)
  const [removeRule, setRemoveRule] = useState(null)

  const statusQ = useQuery({
    queryKey: ['admin', 'casb', 'status'],
    queryFn: async () => (await api.get('/api/v1/security/casb/status')).data,
  })
  const aiQ = useQuery({
    queryKey: ['admin', 'casb', 'ai-safe'],
    queryFn: async () => (await api.get('/api/v1/security/casb/ai-safe')).data,
  })
  const usageQ = useQuery({
    queryKey: ['admin', 'casb', 'ai-usage'],
    queryFn: async () => (await api.get('/api/v1/security/casb/ai-safe/usage?hours=24')).data,
    enabled: Boolean(statusQ.data?.ff_casb_enabled),
  })
  const rulesQ = useQuery({
    queryKey: ['admin', 'casb', 'rules'],
    queryFn: async () => (await api.get('/api/v1/security/casb/rules')).data,
    enabled: Boolean(statusQ.data?.ff_casb_enabled),
  })

  const addMut = useMutation({
    mutationFn: submitCloudRule,
    onSuccess: () => {
      toast(t('rules.ruleSaved'))
      setAddOpen(false)
      void qc.invalidateQueries({ queryKey: ['admin', 'casb'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const removeMut = useMutation({
    mutationFn: async (ruleId) => deleteCasbAppRule(ruleId),
    onSuccess: () => {
      toast(t('rules.ruleRemoved'))
      setRemoveRule(null)
      void qc.invalidateQueries({ queryKey: ['admin', 'casb'] })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const enabled = Boolean(statusQ.data?.ff_casb_enabled)
  const items = rulesQ.data?.items || []
  const ai = aiQ.data || statusQ.data?.ai_safe || {}
  const aiOn = Boolean(ai.ff_casb_ai_safe)
  const usageHosts = usageQ.data?.hosts || []

  const rulesBody = () => {
    if (statusQ.isSuccess && !enabled) {
      return (
        <State kind="empty" title={t('rules.rulesOffTitle')}>
          {[t('rules.rulesOffBody'), t('rules.rulesOffKeepsWorking')].join(' ')}
        </State>
      )
    }
    if (!enabled) return null
    if (rulesQ.isLoading) return <State kind="skeleton" />
    if (rulesQ.isError) {
      return (
        <State kind="error" title={t('rules.loadError')}>
          {formatApiError(rulesQ.error)}
        </State>
      )
    }
    if (items.length === 0) return <State kind="empty" title={t('rules.rulesEmpty')} />
    return (
      <TableFrame label={t('rules.rulesTitle')}>
        <TableHead>
          <TableRow>
            <TableCell header>{t('rules.colHost')}</TableCell>
            <TableCell header>{t('rules.colApplies')}</TableCell>
            <TableCell header>{t('rules.colDecision')}</TableCell>
            {!readOnly ? <TableCell header>{t('rules.colAction')}</TableCell> : null}
          </TableRow>
        </TableHead>
        <tbody>
          {items.map((r) => (
            <TableRow key={r.rule_id || r.host}>
              <TableCell host>{r.host}</TableCell>
              <TableCell>
                {r.path_prefix ? t('rules.appliesPath', { path: r.path_prefix }) : t('rules.appliesAll')}
              </TableCell>
              <TableCell>
                <Chip tone={casbActionChipTone(r.action)}>
                  {t(`rules.${casbActionLabelKey(r.action)}`)}
                </Chip>
              </TableCell>
              {!readOnly ? (
                <TableCell>
                  <Button variant="ghost" onClick={() => setRemoveRule(r)}>
                    {t('rules.remove')}
                  </Button>
                </TableCell>
              ) : null}
            </TableRow>
          ))}
        </tbody>
      </TableFrame>
    )
  }

  return (
    <LicensedCloudAppsGate title={t('rules.title')} subtitle={t('rules.subtitle')}>
      <StandardPage
        title={t('rules.title')}
        subtitle={t('rules.subtitle')}
        honesty={t('rules.honesty')}
        actions={
          readOnly || !enabled ? null : (
            <Button variant="primary" onClick={() => setAddOpen(true)}>
              {t('rules.addRule')}
            </Button>
          )
        }
      >
        {readOnly ? <Notice tone="viewOnly" roleName={t('roles.policyEditor')} /> : null}

        {statusQ.isSuccess && !enabled ? (
          <Notice tone="warning" title={t('rules.rulesOffTitle')}>
            {t('rules.rulesOffBody')}
          </Notice>
        ) : null}

        {statusQ.isPending ? (
          <State kind="skeleton" title={t('rules.loading')} />
        ) : statusQ.isError ? (
          <State kind="error" title={t('rules.loadError')}>
            {formatApiError(statusQ.error)}
          </State>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            <CloudRulesAccessMode />
            <section className="rounded-lg border border-seam bg-panel p-4">
              <h2 className="mb-2 text-base font-semibold text-ink">{t('rules.aiTitle')}</h2>
              <Chip tone={aiOn ? 'allow' : 'neutral'} className="mb-2">
                {aiOn ? t('rules.aiOn') : t('rules.aiOff')}
              </Chip>
              <p className="text-sm text-ink-slate">{t('rules.aiSubtitle')}</p>
              {Array.isArray(ai.hosts) && ai.hosts.length > 0 ? (
                <p className="mt-2 font-mono text-xs text-ink-slate">{ai.hosts.join(' · ')}</p>
              ) : null}
              <p className="mt-2 text-xs text-ink-slate">{t('rules.aiRoadmap')}</p>
            </section>
          </div>
        )}

        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <section className="overflow-hidden rounded-lg border border-seam bg-panel">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-seam px-4 py-3">
              <h2 className="text-base font-semibold">{t('rules.rulesTitle')}</h2>
              <span className="text-xs text-ink-slate">{t('rules.rulesCount', { count: items.length })}</span>
            </div>
            {rulesBody()}
            <p className="border-t border-seam px-4 py-2 text-xs text-ink-slate">
              <Link to="/apps/cloud" className="text-petrol underline-offset-2 hover:underline">
                {t('rules.teamChoicesLink')}
              </Link>
            </p>
          </section>

          <section className="overflow-hidden rounded-lg border border-seam bg-panel">
            <div className="border-b border-seam px-4 py-3">
              <h2 className="text-base font-semibold">{t('rules.usageTitle')}</h2>
              <p className="text-xs text-ink-slate">{t('rules.usageHint')}</p>
            </div>
            {!enabled ? (
              <State kind="empty" title={t('rules.usageEmpty')} />
            ) : usageQ.isPending ? (
              <State kind="skeleton" />
            ) : usageHosts.length === 0 ? (
              <State kind="empty" title={t('rules.usageEmpty')} />
            ) : (
              <TableFrame label={t('rules.usageTitle')}>
                <TableHead>
                  <TableRow>
                    <TableCell header>{t('rules.colApp')}</TableCell>
                    <TableCell header>{t('rules.colVisits')}</TableCell>
                    <TableCell header>{t('rules.colPeople')}</TableCell>
                  </TableRow>
                </TableHead>
                <tbody>
                  {usageHosts.map((row) => (
                    <TableRow key={row.host}>
                      <TableCell host>{row.host}</TableCell>
                      <TableCell>{row.hits ?? '—'}</TableCell>
                      <TableCell>
                        {row.unique_users != null ? row.unique_users : t('rules.peopleGap')}
                      </TableCell>
                    </TableRow>
                  ))}
                </tbody>
              </TableFrame>
            )}
          </section>
        </div>
      </StandardPage>

      <AddCloudRuleDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        onSave={() => setAddOpen(false)}
        saving={addMut.isPending}
        onSubmit={(body) => addMut.mutateAsync(body)}
      />

      <Dialog
        open={removeRule != null}
        onClose={() => setRemoveRule(null)}
        title={t('rules.removeTitle')}
        description={t('rules.removeBody', { host: removeRule?.host ?? '' })}
        onConfirm={() => removeMut.mutate(removeRule.rule_id)}
        confirmLabel={t('rules.removeConfirm')}
        confirmDisabled={removeMut.isPending}
        danger
      />
    </LicensedCloudAppsGate>
  )
}
