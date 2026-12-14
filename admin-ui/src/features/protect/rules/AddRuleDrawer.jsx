import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { RadioCard } from '@/components/ksar/RadioCard.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { neverInspectSuffixWarning, validateRuleDomain } from '@/features/protect/lib/domainInput.js'
import { gateStepsFromCanary } from '@/features/protect/lib/gateSteps.js'
import { RULES_API_PAGE_SIZES } from '@/features/protect/lib/rulePagination.js'
import {
  useBlocklistMutations,
  useOverrideMutations,
  useWhitelistMutations,
} from '@/features/protect/api/usePolicyQueries.js'
import { addSniBypass, getBlocklist, getSniBypassList, getWhitelist } from '@/shared/lib/adminApi.js'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
const TENANT = 'global'
const TEST_PATH = '/admin/classify/test'

/** @typedef {'1d'|'7d'|'30d'|'date'|'never'} ExpiryPreset */

/**
 * @param {ExpiryPreset} preset
 * @param {string} [dateValue] yyyy-mm-dd when preset is date
 * @returns {string|null} ISO expires_at or null for never
 */
export function expiresAtFromPreset(preset, dateValue = '') {
  if (preset === 'never') return null
  const now = Date.now()
  if (preset === '1d') return new Date(now + 1 * 86400_000).toISOString()
  if (preset === '7d') return new Date(now + 7 * 86400_000).toISOString()
  if (preset === '30d') return new Date(now + 30 * 86400_000).toISOString()
  if (preset === 'date' && dateValue) {
    const d = new Date(`${dateValue}T23:59:59.000Z`)
    if (!Number.isNaN(d.getTime())) return d.toISOString()
  }
  return null
}

/**
 * @param {{
 *   open: boolean,
 *   onClose: () => void,
 *   onSaved?: (domain: string, result: { kind: string, notApplied: string }) => void,
 *   initialDomain?: string,
 *   canEdit: boolean,
 *   isAdmin: boolean,
 *   canPreview?: boolean,
 * }} props
 * `canPreview`: the verdict preview calls /admin/classify/test-canary, which only a superadmin
 * may use; other roles get no preview rather than an "Insufficient permissions" box.
 */
export function AddRuleDrawer({ open, onClose, onSaved, initialDomain = '', canEdit, isAdmin, canPreview = false }) {
  const { t } = useTranslation('protect')
  const qc = useQueryClient()
  const [domain, setDomain] = useState(initialDomain)
  const [ruleType, setRuleType] = useState('allow')
  const [overrideVerdict, setOverrideVerdict] = useState('allow')
  /** @type {[ExpiryPreset, function]} */
  const [expiryPreset, setExpiryPreset] = useState('never')
  const [expiryDate, setExpiryDate] = useState('')
  const [conflict, setConflict] = useState(null)
  const [discardOpen, setDiscardOpen] = useState(false)

  const whitelistMut = useWhitelistMutations(TENANT)
  const blocklistMut = useBlocklistMutations(TENANT)
  const overrideMut = useOverrideMutations(TENANT)
  const { add: setOverrideMut } = overrideMut

  const sniMut = useMutation({
    mutationFn: (value) => addSniBypass(value),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin', 'sni-bypass'] }),
  })

  const previewQ = useQuery({
    queryKey: ['protect', 'rule-preview', domain],
    queryFn: async () => {
      const check = validateRuleDomain(domain)
      if (!check.ok) return null
      const { data } = await api.post(TEST_PATH, { url: `https://${check.value}` })
      return data
    },
    enabled: open && canPreview && validateRuleDomain(domain).ok,
    staleTime: 30_000,
  })
  const sniSuffixWarning = ruleType === 'sni' ? neverInspectSuffixWarning(domain) : ''

  useEffect(() => {
    if (open) {
      setDomain(initialDomain)
      setRuleType('allow')
      setOverrideVerdict('allow')
      setExpiryPreset('never')
      setExpiryDate('')
      setConflict(null)
    }
  }, [open, initialDomain])

  useEffect(() => {
    let cancelled = false
    async function detect() {
      const check = validateRuleDomain(domain)
      setConflict(null)
      if (!check.ok) return
      const q = check.value
      // The list API refuses page sizes other than 50/100/500/1000 (F-014); 5 was a silent 422.
      const pageSize = RULES_API_PAGE_SIZES[0]
      try {
        const [wl, bl] = await Promise.all([
          getWhitelist(TENANT, { page: 1, pageSize, q }),
          getBlocklist(TENANT, { page: 1, pageSize, q }),
        ])
        if (cancelled) return
        const inWl = (wl?.domains || []).some((d) => d === q)
        const inBl = (bl?.domains || []).some((d) => d === q)
        if (ruleType === 'allow' && inBl) setConflict('blocklist')
        if (ruleType === 'block' && inWl) setConflict('allowlist')
        if (ruleType === 'allow' && inWl) setConflict('duplicate_allow')
        if (ruleType === 'block' && inBl) setConflict('duplicate_block')
        if (ruleType === 'sni' && isAdmin) {
          const sni = await getSniBypassList()
          const list = Array.isArray(sni?.domains) ? sni.domains : Array.isArray(sni) ? sni : []
          if (list.some((d) => (typeof d === 'string' ? d : d?.domain) === q)) setConflict('duplicate_sni')
        }
      } catch {
        /* preview-only */
      }
    }
    void detect()
    return () => {
      cancelled = true
    }
  }, [domain, ruleType, isAdmin])

  const dirty = useMemo(() => {
    if (!open) return false
    return (
      domain.trim() !== (initialDomain || '').trim() ||
      ruleType !== 'allow' ||
      overrideVerdict !== 'allow' ||
      expiryPreset !== 'never' ||
      Boolean(expiryDate)
    )
  }, [open, domain, initialDomain, ruleType, overrideVerdict, expiryPreset, expiryDate])

  const saving =
    whitelistMut.add.isPending ||
    blocklistMut.add.isPending ||
    setOverrideMut.isPending ||
    sniMut.isPending

  function requestClose() {
    if (dirty && !saving) setDiscardOpen(true)
    else onClose()
  }

  async function onSave() {
    const check = validateRuleDomain(domain)
    if (!check.ok || !canEdit) return
    const value = check.value
    const expiresAt = ruleType === 'sni' ? null : expiresAtFromPreset(expiryPreset, expiryDate)
    try {
      let answer = null
      if (ruleType === 'allow') {
        answer = await whitelistMut.add.mutateAsync(
          expiresAt ? { domain: value, expires_at: expiresAt } : value,
        )
      } else if (ruleType === 'block') {
        answer = await blocklistMut.add.mutateAsync(
          expiresAt ? { domain: value, expires_at: expiresAt } : value,
        )
      } else if (ruleType === 'override') {
        answer = await setOverrideMut.mutateAsync({
          domain: value,
          verdict: overrideVerdict,
          expires_at: expiresAt || undefined,
        })
      } else if (ruleType === 'sni' && isAdmin) answer = await sniMut.mutateAsync(value)
      onClose()
      // W1-A: a do-not-inspect save the edge did not take comes back with `not_applied`.
      const notApplied = typeof answer?.not_applied === 'string' ? answer.not_applied : ''
      onSaved?.(value, { kind: ruleType, notApplied })
      setDomain('')
    } catch {
      /* errors shown below */
    }
  }

  const expiryOptions = useMemo(
    () => [
      { value: '1d', title: t('rules.expiry1d'), description: t('rules.expiry1dHint') },
      { value: '7d', title: t('rules.expiry7d'), description: t('rules.expiry7dHint') },
      { value: '30d', title: t('rules.expiry30d'), description: t('rules.expiry30dHint') },
      { value: 'date', title: t('rules.expiryDate'), description: t('rules.expiryDateHint') },
      { value: 'never', title: t('rules.expiryNever'), description: t('rules.expiryNeverHint') },
    ],
    [t],
  )

  const ruleTypeOptions = useMemo(() => {
    const opts = [
      { value: 'allow', title: t('rules.typeAllow'), description: t('rules.typeAllowHint') },
      { value: 'block', title: t('rules.typeBlock'), description: t('rules.typeBlockHint') },
      { value: 'override', title: t('rules.typeForced'), description: t('rules.typeForcedHint') },
    ]
    if (isAdmin) opts.push({ value: 'sni', title: t('rules.typeSni'), description: t('rules.typeSniHint') })
    return opts
  }, [isAdmin, t])

  const fieldError = validateRuleDomain(domain).ok ? null : t('rules.invalidDomain')
  const steps = gateStepsFromCanary(previewQ.data, t)
  const saveError =
    whitelistMut.add.error || blocklistMut.add.error || setOverrideMut.error || sniMut.error

  return (
    <>
      <Drawer
        open={open}
        onClose={requestClose}
        title={t('rules.addTitle')}
        footer={
          canEdit ? (
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={requestClose}>
                {t('rules.cancel')}
              </Button>
              <Button
                variant="primary"
                disabled={!validateRuleDomain(domain).ok || saving || Boolean(conflict?.startsWith('duplicate'))}
                onClick={() => void onSave()}
              >
                {saving ? t('rules.saving') : t('rules.saveRule')}
              </Button>
            </div>
          ) : null
        }
      >
        <div className="flex flex-col gap-4">
          <Field
            id="add-rule-domain"
            label={t('rules.domainLabel')}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder={t('rules.domainPlaceholder')}
            error={fieldError}
            mono
          />
          <RadioCard
            label={t('rules.ruleType')}
            name="rule-type"
            value={ruleType}
            onChange={setRuleType}
            options={ruleTypeOptions}
          />
          {ruleType === 'override' ? (
            <RadioCard
              label={t('rules.forcedVerdict')}
              name="override-verdict"
              value={overrideVerdict}
              onChange={setOverrideVerdict}
              options={[
                { value: 'allow', title: t('rules.forceAllow') },
                { value: 'block', title: t('rules.forceBlock') },
              ]}
            />
          ) : null}
          {ruleType !== 'sni' ? (
            <div data-testid="rule-expiry" className="flex flex-col gap-2">
              <p className="text-sm font-medium text-ink">{t('rules.expiryUntil')}</p>
              <div role="radiogroup" aria-label={t('rules.expiryUntil')} className="flex flex-col gap-2">
                {expiryOptions.map((option) => {
                  const selected = expiryPreset === option.value
                  const inputId = `rule-expiry-${option.value}`
                  return (
                    <label
                      key={option.value}
                      htmlFor={inputId}
                      data-expiry={option.value}
                      data-selected={selected ? 'true' : 'false'}
                      className={
                        selected
                          ? 'flex cursor-pointer gap-3 rounded-lg border-2 border-petrol bg-petrol-wash px-3 py-3'
                          : 'flex cursor-pointer gap-3 rounded-lg border border-seam-strong bg-panel px-3 py-3'
                      }
                    >
                      <input
                        id={inputId}
                        type="radio"
                        name="rule-expiry"
                        value={option.value}
                        data-expiry={option.value}
                        checked={selected}
                        onChange={() => setExpiryPreset(/** @type {ExpiryPreset} */ (option.value))}
                        className="mt-1 accent-[var(--petrol-fill)]"
                      />
                      <span>
                        <span className="block text-sm font-semibold text-ink">{option.title}</span>
                        {option.description ? (
                          <span className="mt-0.5 block text-[0.8125rem] text-ink-slate">{option.description}</span>
                        ) : null}
                      </span>
                    </label>
                  )
                })}
              </div>
              {expiryPreset === 'date' ? (
                <Field
                  id="add-rule-expiry-date"
                  label={t('rules.expiryDateLabel')}
                  type="date"
                  value={expiryDate}
                  onChange={(e) => setExpiryDate(e.target.value)}
                />
              ) : null}
            </div>
          ) : null}
          {conflict === 'blocklist' || conflict === 'allowlist' ? (
            <Notice tone="warning" title={t('rules.conflictTitle')}>
              {t(`rules.conflict_${conflict}`)}
            </Notice>
          ) : null}
          {conflict?.startsWith('duplicate') ? (
            <Notice tone="info" title={t('rules.duplicateTitle')}>
              {t('rules.duplicateBody')}
            </Notice>
          ) : null}
          {sniSuffixWarning ? (
            <Notice tone="warning" title={t('rules.sniSuffixRiskTitle', 'Shared-hosting suffix')}>
              {sniSuffixWarning}
            </Notice>
          ) : null}
          {canPreview ? (
            <div>
              <p className="mb-2 text-sm font-medium text-ink">{t('rules.previewGates')}</p>
              {previewQ.isFetching ? <p className="text-sm text-ink-slate">{t('rules.previewLoading')}</p> : null}
              {previewQ.isError ? (
                <Notice tone="warning" title={t('rules.previewUnavailable')}>
                  {formatApiError(previewQ.error)}
                </Notice>
              ) : null}
              {previewQ.data ? <GatePassage label={t('rules.previewGates')} steps={steps} /> : null}
            </div>
          ) : null}
          {saveError ? (
            <Notice tone="warning" title={t('rules.saveFailed')}>
              {formatApiError(saveError)}
            </Notice>
          ) : null}
          {!canEdit ? <Notice tone="viewOnly" title={t('rules.readOnly')} /> : null}
        </div>
      </Drawer>
      <Dialog
        open={discardOpen}
        title={t('rules.unsavedTitle')}
        description={t('rules.unsavedBody')}
        danger
        onClose={() => setDiscardOpen(false)}
        onConfirm={() => {
          setDiscardOpen(false)
          onClose()
        }}
        confirmLabel={t('rules.discard')}
      />
    </>
  )
}
