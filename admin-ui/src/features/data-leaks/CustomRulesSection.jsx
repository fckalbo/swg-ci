import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import {
  createDlpCustomRule,
  deleteDlpCustomRule,
  getDlpCustomRules,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

const RULES_KEY = ['admin', 'dlp-rules']
const RISK_LEVELS = ['critical', 'high', 'medium', 'low']

/** @param {{ title: string, hint: string }} props */
function RulesSectionHeading({ title, hint }) {
  return (
    <div>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="text-xs text-ink-slate">{hint}</p>
    </div>
  )
}

/** @param {object} props */
function CustomRuleForm({
  name,
  regexPattern,
  riskLevel,
  description,
  riskLevels,
  onName,
  onRegex,
  onRisk,
  onDescription,
  onCancel,
  onSave,
  saving,
  riskLabel,
  t,
}) {
  return (
    <div className="flex flex-col gap-3">
      <Field id="cr-name" label={t('customRulesName')} value={name} onChange={(e) => onName(e.target.value)} />
      <Field
        id="cr-regex"
        mono
        label={t('customRulesRegex')}
        value={regexPattern}
        onChange={(e) => onRegex(e.target.value)}
      />
      <label className="text-sm">
        <span className="text-ink-slate">{t('customRulesRisk')}</span>
        <select
          className="mt-1 w-full rounded-md border border-seam bg-panel px-2 py-1.5"
          value={riskLevel}
          onChange={(e) => onRisk(e.target.value)}
        >
          {riskLevels.map((level) => (
            <option key={level} value={level}>
              {riskLabel(level)}
            </option>
          ))}
        </select>
      </label>
      <Field
        id="cr-desc"
        label={t('customRulesDescription')}
        value={description}
        onChange={(e) => onDescription(e.target.value)}
      />
      <div className="flex justify-end gap-2">
        <Button variant="secondary" onClick={onCancel}>
          {t('common.cancel')}
        </Button>
        <Button disabled={!name.trim() || !regexPattern.trim() || saving} onClick={onSave}>
          {saving ? t('common.saving') : t('common.save')}
        </Button>
      </div>
    </div>
  )
}

export default function CustomRulesSection() {
  const { t } = useTranslation('dataleaks')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [regexPattern, setRegexPattern] = useState('')
  const [riskLevel, setRiskLevel] = useState('high')
  const [description, setDescription] = useState('')
  const [pending, setPending] = useState(null)

  const rulesQ = useQuery({ queryKey: RULES_KEY, queryFn: getDlpCustomRules, staleTime: 30_000 })
  const rules = rulesQ.data?.rules ?? []

  const createMut = useMutation({
    mutationFn: () =>
      createDlpCustomRule({
        name: name.trim(),
        regex_pattern: regexPattern.trim(),
        risk_level: riskLevel,
        description: description.trim() || undefined,
      }),
    onSuccess: () => {
      setOpen(false)
      setName('')
      setRegexPattern('')
      setDescription('')
      toast(t('customRulesSaved'))
      void qc.invalidateQueries({ queryKey: RULES_KEY })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const deleteMut = useMutation({
    mutationFn: (ruleId) => deleteDlpCustomRule(ruleId),
    onSuccess: () => {
      setPending(null)
      toast(t('customRulesDeleted'))
      void qc.invalidateQueries({ queryKey: RULES_KEY })
    },
  })

  function riskLabel(level) {
    const key = `customRulesRisk${level.charAt(0).toUpperCase()}${level.slice(1)}`
    return t(key)
  }

  return (
    <section className="space-y-3 border-t border-seam pt-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <RulesSectionHeading title={t('customRulesTitle')} hint={t('customRulesHint')} />
        {canPolicyEdit ? (
          <Button type="button" onClick={() => setOpen(true)}>
            {t('customRulesAdd')}
          </Button>
        ) : null}
      </div>
      {rulesQ.isPending ? <TableSkeleton columns={4} /> : null}
      {rulesQ.isError ? (
        <State kind="error" title={t('customRulesLoadError')} onAction={() => rulesQ.refetch()}>
          {formatApiError(rulesQ.error)}
        </State>
      ) : null}
      {!rulesQ.isPending && !rulesQ.isError && rules.length === 0 ? (
        <State kind="empty" title={t('customRulesEmpty')} />
      ) : null}
      {rules.length ? (
        <Table>
          <TableFrame label={t('customRulesTitle')}>
            <TableHead>
              <tr>
                <TableCell header>{t('customRulesColName')}</TableCell>
                <TableCell header>{t('customRulesColRegex')}</TableCell>
                <TableCell header>{t('customRulesColRisk')}</TableCell>
                <TableCell header>{t('customRulesColStatus')}</TableCell>
                {canPolicyEdit ? <TableCell header>{t('common.actions')}</TableCell> : null}
              </tr>
            </TableHead>
            <tbody>
              {rules.map((rule) => (
                <TableRow key={rule.rule_id}>
                  <TableCell>{rule.name}</TableCell>
                  <TableCell host className="max-w-[16rem] truncate">
                    {rule.regex_pattern}
                  </TableCell>
                  <TableCell>{riskLabel(String(rule.risk_level || 'medium').toLowerCase())}</TableCell>
                  <TableCell>{rule.is_active ? t('customRulesActive') : t('customRulesInactive')}</TableCell>
                  {canPolicyEdit ? (
                    <TableCell>
                      <Button variant="ghost" onClick={() => setPending({ rule_id: rule.rule_id, name: rule.name })}>
                        {t('common.delete')}
                      </Button>
                    </TableCell>
                  ) : null}
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
        </Table>
      ) : null}

      <Dialog open={open} title={t('customRulesAddTitle')} onClose={() => setOpen(false)}>
        <CustomRuleForm
          name={name}
          regexPattern={regexPattern}
          riskLevel={riskLevel}
          description={description}
          riskLevels={RISK_LEVELS}
          onName={setName}
          onRegex={setRegexPattern}
          onRisk={setRiskLevel}
          onDescription={setDescription}
          onCancel={() => setOpen(false)}
          onSave={() => createMut.mutate()}
          saving={createMut.isPending}
          riskLabel={riskLabel}
          t={t}
        />
      </Dialog>

      <Dialog
        open={Boolean(pending)}
        title={t('customRulesDeleteTitle')}
        onClose={() => setPending(null)}
        danger
        confirmLabel={t('common.delete')}
        onConfirm={() => pending && deleteMut.mutate(pending.rule_id)}
      >
        {t('customRulesDeleteBody', { name: pending?.name ?? '' })}
      </Dialog>
    </section>
  )
}
