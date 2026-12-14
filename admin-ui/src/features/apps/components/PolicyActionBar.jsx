import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'

/**
 * @param {{
 *   dirty: boolean,
 *   stats: { adds: number, removes: number, changes: number },
 *   checkPending?: boolean,
 *   applyDisabled?: boolean,
 *   readOnly?: boolean,
 *   onCancel?: () => void,
 *   onCheck?: () => void,
 *   onApply?: () => void,
 * }} props
 */
export function PolicyActionBar({
  dirty,
  stats,
  checkPending,
  applyDisabled,
  readOnly,
  onCancel,
  onCheck,
  onApply,
}) {
  const { t } = useTranslation('apps')
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-seam bg-panel px-4 py-3">
      <p className="text-xs text-ink-slate">
        {dirty
          ? t('policy.draftStats', {
              adds: stats.adds,
              removes: stats.removes,
              changes: stats.changes,
            })
          : t('policy.draftClean')}
      </p>
      <div className="flex flex-wrap gap-2">
        {dirty && onCancel && !readOnly ? (
          <Button variant="ghost" onClick={onCancel}>
            {t('policy.cancelEdits')}
          </Button>
        ) : null}
        <Button variant="secondary" disabled={readOnly || checkPending} onClick={onCheck}>
          {t('policy.checkFirst')}
        </Button>
        <Button variant="primary" disabled={readOnly || applyDisabled || !dirty} onClick={onApply}>
          {t('policy.applyChanges')}
        </Button>
      </div>
    </div>
  )
}
