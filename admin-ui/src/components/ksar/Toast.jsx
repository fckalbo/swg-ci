import { XIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'

/**
 * Undo toast. Ink night in both themes, because it floats above the page.
 * @param {{ open: boolean, message: string, actionLabel?: string, onAction?: () => void, onClose?: () => void }} props
 */
export function Toast({ open, message, actionLabel, onAction, onClose }) {
  const { t } = useTranslation()
  if (!open) return null
  return (
    <div
      role="status"
      className="ksar-toast fixed end-4 bottom-4 z-50 flex max-w-sm items-center gap-3 rounded-lg bg-toast px-4 py-3 text-sm text-toast-fg"
    >
      <span className="min-w-0 flex-1">{message}</span>
      {onAction ? (
        <button type="button" className="font-semibold underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol" onClick={onAction}>
          {actionLabel || t('ksar.undo')}
        </button>
      ) : null}
      {onClose ? (
        <button
          type="button"
          className="rounded-md p-1 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
          aria-label={t('ksar.dismiss')}
          onClick={onClose}
        >
          <XIcon className="size-4" aria-hidden />
        </button>
      ) : null}
    </div>
  )
}
