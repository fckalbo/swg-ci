import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ConfirmActionDialog } from '@/components/ConfirmActionDialog.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { createKeywordRule, deleteKeywordRule, patchKeywordRule, useKeywordPreview } from '../api.js'
import { formatToday } from '../lib/coverage.js'
import { previewOver, resultKey, validatePhrases } from '../lib/rulesForm.js'

const inputClass =
  'min-h-9 w-full rounded-md border border-seam-strong bg-panel px-2 py-1 text-[0.8125rem] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-petrol'

/** The counts are per rule (the rule's own outcome), and "10,000+" when the server capped them. A preview rule's
 * read "Would have stopped …", an enforced rule's "Stopped …" (resultKey). */
function RuleResult({ rule }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const q = useKeywordPreview(rule.id)
  if (q.isPending) return <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.keywords.resultLoading')}</p>
  if (q.isError) return <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.keywords.resultError')}</p>
  const { would_block: blocked, would_record: recorded, capped, samples = [] } = q.data ?? {}
  return (
    <div className="flex flex-col gap-1">
      <p className="text-[0.8125rem] tabular-nums text-ink">
        {t(`ai.rules.keywords.${resultKey(rule)}`, {
          blocked: formatToday(blocked, capped),
          recorded: formatToday(recorded, capped),
        })}
      </p>
      <div>
        <Button variant="ghost" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          {open ? t('ai.rules.keywords.hideExcerpts') : t('ai.rules.keywords.showExcerpts')}
        </Button>
      </div>
      {open ? (
        <div className="rounded-md bg-panel-sunk px-3 py-2 text-[0.8125rem]">
          <p className="font-medium text-ink">{t('ai.rules.keywords.excerptsTitle')}</p>
          {samples.length === 0 ? (
            <p className="text-ink-slate">{t('ai.rules.keywords.noExcerpts')}</p>
          ) : (
            <ul className="mt-1 list-disc ps-5 font-mono text-ink-slate" dir="ltr">
              {samples.slice(0, 20).map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          )}
        </div>
      ) : null}
    </div>
  )
}

function RuleDialog({ rule, onClose, write, revision, pending }) {
  const { t } = useTranslation()
  const [name, setName] = useState(rule?.name ?? '')
  const [text, setText] = useState(rule ? rule.phrases.join('\n') : '')
  const [action, setAction] = useState(rule?.action ?? 'warn')
  const check = validatePhrases(text)
  const ready = name.trim() !== '' && check.error === '' && !pending

  async function submit() {
    let ok
    if (rule) {
      const body = { revision }
      if (name.trim() !== rule.name) body.name = name.trim()
      if (action !== rule.action) body.action = action
      if (text !== rule.phrases.join('\n')) body.phrases = check.phrases
      ok = await write(() => patchKeywordRule(rule.id, body))
    } else {
      ok = await write(() => createKeywordRule({ revision, name: name.trim(), phrases: check.phrases, action }))
    }
    if (ok) onClose()
  }

  return (
    <Dialog
      open
      title={rule ? t('ai.rules.keywords.editTitle') : t('ai.rules.keywords.newTitle')}
      description={rule ? undefined : t('ai.rules.keywords.startsInPreview')}
      onClose={onClose}
      onConfirm={submit}
      confirmLabel={t('ai.rules.keywords.save')}
      confirmDisabled={!ready}
    >
      <div className="flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.keywords.name')}
          <input className={inputClass} aria-label={t('ai.rules.keywords.name')} maxLength={64} value={name}
            onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.keywords.phrases')}
          <textarea className={inputClass} rows={5} dir="auto" aria-label={t('ai.rules.keywords.phrases')} value={text}
            onChange={(e) => setText(e.target.value)} />
        </label>
        {text !== '' && check.error ? (
          <p className="text-[0.8125rem] text-block" role="alert">{t(`ai.rules.keywords.phraseError.${check.error}`)}</p>
        ) : null}
        <label className="flex flex-col gap-1 text-[0.8125rem] font-medium text-ink">
          {t('ai.rules.keywords.action')}
          <select className={inputClass} aria-label={t('ai.rules.keywords.action')} value={action}
            onChange={(e) => setAction(e.target.value)}>
            {['warn', 'block'].map((a) => (
              <option key={a} value={a}>{t(`ai.rules.action.${a}`)}</option>
            ))}
          </select>
        </label>
        {rule?.state === 'enforce' ? (
          <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.keywords.editPreviewHint')}</p>
        ) : null}
      </div>
    </Dialog>
  )
}

/** Section 2: the admin's own keyword rules. Phrases are admin data: shown here, never logged. */
export function KeywordRules({ data, canEdit, write, pending }) {
  const { t } = useTranslation()
  const [dialog, setDialog] = useState(null) // { rule } | 'new'
  const [confirm, setConfirm] = useState(null) // { kind: 'enforce' | 'delete', rule }
  const rules = data.keywords ?? []
  const revision = data.revision

  return (
    <section className="flex flex-col gap-3" aria-labelledby="ai-rules-keywords">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="ai-rules-keywords" className="text-base font-semibold text-ink">{t('ai.rules.keywords.title')}</h2>
        {canEdit ? <Button onClick={() => setDialog('new')}>{t('ai.rules.keywords.add')}</Button> : null}
      </div>
      {rules.length === 0 ? <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.keywords.empty')}</p> : null}
      <ul className="flex flex-col gap-3">
        {rules.map((rule) => {
          const enforced = rule.state === 'enforce'
          const over = previewOver(rule)
          return (
            <li key={rule.id} data-rule={rule.id} className="flex flex-col gap-2 rounded-lg border border-seam bg-panel px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-ink">{rule.name}</span>
                <span className="text-xs text-ink-slate">{t('ai.rules.keywords.phraseCount', { count: rule.phrases.length })}</span>
                <Chip tone={rule.action === 'block' ? 'block' : 'safe'}>{t(`ai.rules.action.${rule.action}`)}</Chip>
                <Chip tone={enforced ? 'allow' : over ? 'safe' : 'accent'}>
                  {enforced ? t('ai.rules.keywords.enforced') : over ? t('ai.rules.keywords.over') : t('ai.rules.keywords.preview')}
                </Chip>
              </div>
              <RuleResult rule={rule} />
              {canEdit ? (
                <div className="flex flex-wrap gap-2">
                  {enforced ? null : (
                    <Button variant="secondary" disabled={pending} onClick={() => setConfirm({ kind: 'enforce', rule })}>
                      {t('ai.rules.keywords.enforce')}
                    </Button>
                  )}
                  <Button variant="secondary" onClick={() => setDialog({ rule })}>{t('ai.rules.keywords.edit')}</Button>
                  <Button variant="danger-outline" disabled={pending} onClick={() => setConfirm({ kind: 'delete', rule })}>
                    {t('ai.rules.keywords.delete')}
                  </Button>
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>

      {dialog ? (
        <RuleDialog
          rule={dialog === 'new' ? null : dialog.rule}
          onClose={() => setDialog(null)}
          write={write}
          revision={revision}
          pending={pending}
        />
      ) : null}

      <ConfirmActionDialog
        open={Boolean(confirm)}
        onOpenChange={(open) => {
          if (!open) setConfirm(null)
        }}
        title={
          confirm?.kind === 'enforce'
            ? t('ai.rules.keywords.enforceConfirm', { rule: confirm?.rule.name })
            : t('ai.rules.keywords.deleteConfirm', { rule: confirm?.rule.name })
        }
        variant={confirm?.kind === 'enforce' ? 'default' : 'destructive'}
        confirmLabel={confirm?.kind === 'enforce' ? t('ai.rules.keywords.enforce') : t('ai.rules.keywords.delete')}
        isPending={pending}
        onConfirm={() => {
          const c = confirm
          setConfirm(null)
          if (!c) return
          if (c.kind === 'enforce') void write(() => patchKeywordRule(c.rule.id, { revision, state: 'enforce' }))
          else void write(() => deleteKeywordRule(c.rule.id, revision))
        }}
      />
    </section>
  )
}
