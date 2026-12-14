import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow } from '@/components/ksar/Table.jsx'
import { putRuleActions } from '../api.js'
import { allowedActions } from '../lib/rulesForm.js'

const selectClass =
  'min-h-9 rounded-md border border-seam-strong bg-panel px-2 py-1 text-[0.8125rem] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-petrol'

/**
 * Section 1: the action for each data type and tool class. A cell offers only `actions_for[type]`;
 * only values that differ from the built-in are stored, so an unchanged cell stays on the built-in.
 */
export function ActionsGrid({ data, apps, canEdit, write, pending }) {
  const { t } = useTranslation()
  const types = data.data_types ?? []
  const classes = data.classes ?? []
  const effective = (cls, type) => data.actions?.[cls]?.[type] ?? data.builtin?.[cls]?.[type]

  function change(cls, type, value) {
    const next = Object.fromEntries(Object.entries(data.actions ?? {}).map(([c, a]) => [c, { ...a }]))
    if (value === data.builtin?.[cls]?.[type]) {
      if (next[cls]) delete next[cls][type]
    } else {
      next[cls] = { ...next[cls], [type]: value }
    }
    for (const c of Object.keys(next)) if (Object.keys(next[c]).length === 0) delete next[c]
    void write(() => putRuleActions({ revision: data.revision, actions: next }))
  }

  const overrides = Object.entries(data.overrides ?? {})
  const appName = (id) => apps.find((a) => a.id === id)?.name ?? id

  return (
    <section className="flex flex-col gap-3" aria-labelledby="ai-rules-grid">
      <h2 id="ai-rules-grid" className="text-base font-semibold text-ink">{t('ai.rules.grid.title')}</h2>
      <Table>
        <TableFrame label={t('ai.rules.grid.tableLabel')}>
          <TableHead>
            <tr>
              <TableCell header>{t('ai.rules.grid.col')}</TableCell>
              {classes.map((c) => (
                <TableCell header key={c}>{t(`ai.tools.class.${c}`, { defaultValue: c })}</TableCell>
              ))}
            </tr>
          </TableHead>
          <tbody>
            {types.map((type) => (
              <TableRow key={type}>
                <TableCell>
                  <span className="font-medium text-ink">{t(`ai.rules.type.${type}`, { defaultValue: type })}</span>
                </TableCell>
                {classes.map((cls) => {
                  const value = effective(cls, type)
                  const builtin = value === data.builtin?.[cls]?.[type]
                  const label = `${t(`ai.rules.type.${type}`)}: ${t(`ai.tools.class.${cls}`)}`
                  return (
                    <TableCell key={cls}>
                      <div className="flex flex-wrap items-center gap-2">
                        {canEdit ? (
                          <select
                            className={selectClass}
                            aria-label={label}
                            value={value ?? ''}
                            disabled={pending}
                            onChange={(e) => change(cls, type, e.target.value)}
                          >
                            {allowedActions(type, data.actions_for).map((a) => (
                              <option key={a} value={a}>{t(`ai.rules.action.${a}`, { defaultValue: a })}</option>
                            ))}
                          </select>
                        ) : (
                          <span>{t(`ai.rules.action.${value}`, { defaultValue: String(value ?? '—') })}</span>
                        )}
                        {builtin ? <Chip tone="neutral">{t('ai.rules.grid.builtin')}</Chip> : null}
                      </div>
                    </TableCell>
                  )
                })}
              </TableRow>
            ))}
          </tbody>
        </TableFrame>
      </Table>
      <p className="text-[0.8125rem] text-ink-slate">{t('ai.rules.grid.note')}</p>
      <p className="text-[0.8125rem]">
        <Link to="/ai/tools" className="font-medium text-petrol underline">{t('ai.rules.grid.failLink')}</Link>
      </p>
      <details className="rounded-lg border border-seam bg-panel px-4 py-2">
        <summary className="cursor-pointer text-sm font-medium text-ink">{t('ai.rules.overrides.title')}</summary>
        {overrides.length === 0 ? (
          <p className="mt-2 text-[0.8125rem] text-ink-slate">{t('ai.rules.overrides.none')}</p>
        ) : (
          <ul className="mt-2 flex flex-col gap-1 text-[0.8125rem]">
            {overrides.map(([id, acts]) => (
              <li key={id}>
                <span className="font-medium text-ink">{appName(id)}: </span>
                {Object.entries(acts)
                  .map(([type, a]) => `${t(`ai.rules.type.${type}`, { defaultValue: type })} — ${t(`ai.rules.action.${a}`, { defaultValue: a })}`)
                  .join(' · ')}
              </li>
            ))}
          </ul>
        )}
      </details>
    </section>
  )
}
