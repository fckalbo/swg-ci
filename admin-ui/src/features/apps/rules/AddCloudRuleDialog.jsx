import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { createCasbAppRule } from '@/features/access/accessApi.js'
import { casbRuleAction, validateRuleHost } from '@/features/apps/lib/casbRuleForm.js'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { RadioCard } from '@/components/ksar/RadioCard.jsx'
import { Segmented } from '@/components/ksar/Segmented.jsx'

/**
 * @param {{ open: boolean, onClose: () => void, onSave: () => void, saving?: boolean, onSubmit: (body: { host: string, action: string, path_prefix: string }) => Promise<void> }} props
 */
export function AddCloudRuleDialog({ open, onClose, onSave, saving, onSubmit }) {
  const { t } = useTranslation('apps')
  const [host, setHost] = useState('')
  const [scope, setScope] = useState('uploads')
  const [decision, setDecision] = useState('block')

  const validated = useMemo(() => validateRuleHost(host), [host])
  const action = casbRuleAction(scope, decision)

  return (
    <Dialog
      open={open}
      onClose={() => {
        onClose()
        setHost('')
        setScope('uploads')
        setDecision('block')
      }}
      title={t('rules.addRuleTitle')}
      description={t('rules.addRuleHint')}
      onConfirm={async () => {
        if (!validated.ok) return
        await onSubmit({
          host: validated.host,
          action,
          path_prefix: '/',
        })
        onSave()
        setHost('')
      }}
      confirmLabel={t('rules.saveRule')}
      confirmDisabled={!validated.ok || saving}
    >
      <div className="flex flex-col gap-4">
        <Field
          id="casb-rule-host"
          label={t('rules.colHost')}
          mono
          value={host}
          onChange={(e) => setHost(e.target.value)}
          error={host && !validated.ok ? t('rules.hostInvalid') : undefined}
        />
        <Segmented
          label={t('rules.addScopeLabel')}
          value={scope}
          onChange={setScope}
          options={[
            { value: 'uploads', label: t('rules.scopeUploads') },
            { value: 'everything', label: t('rules.scopeEverything') },
          ]}
        />
        <RadioCard
          name="casb-rule-decision"
          label={t('rules.addDecisionLabel')}
          value={decision}
          onChange={setDecision}
          options={[
            { value: 'allow', title: t('rules.decisionAllow'), description: t('rules.decisionAllowHint') },
            { value: 'block', title: t('rules.decisionBlock'), description: t('rules.decisionBlockHint') },
          ]}
        />
        <p className="text-xs text-ink-slate">
          {t('rules.addActionPreview', { action: t(`rules.storedActions.${action}`) })}
        </p>
      </div>
    </Dialog>
  )
}

/** @param {{ host: string, action: string, path_prefix?: string }} body */
export async function submitCloudRule(body) {
  return createCasbAppRule(body)
}
