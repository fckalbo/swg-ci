import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'

/**
 * Y24 — list changes; save and leave, or leave without saving.
 * @param {{
 *   open: boolean,
 *   changes: string[],
 *   onClose: () => void,
 *   onSaveAndLeave?: () => void | Promise<void>,
 *   onLeave: () => void,
 *   saving?: boolean,
 * }} props
 */
export function UnsavedLeaveDialog({ open, changes, onClose, onSaveAndLeave, onLeave, saving = false }) {
  const { t } = useTranslation()
  return (
    <Dialog
      open={open}
      danger
      inline
      title={t('settingsUnsaved.title')}
      description={t('settingsUnsaved.detail')}
      onClose={onClose}
      cancelLabel={t('settingsUnsaved.stay')}
    >
      {changes.length ? (
        <ul className="mb-4 list-disc ps-5 text-sm text-ink-slate">
          {changes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onClose}>
          {t('settingsUnsaved.stay')}
        </Button>
        <Button type="button" variant="danger" disabled={saving} onClick={onLeave}>
          {t('settingsUnsaved.leave')}
        </Button>
        {onSaveAndLeave ? (
          <Button type="button" variant="primary" disabled={saving} onClick={() => onSaveAndLeave()}>
            {saving ? t('settingsUnsaved.saving') : t('settingsUnsaved.saveAndLeave')}
          </Button>
        ) : null}
      </div>
    </Dialog>
  )
}
