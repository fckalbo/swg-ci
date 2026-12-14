import { useId, useRef } from 'react'
import { createPortal } from 'react-dom'
import { XIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLayer } from './useLayer.js'

/**
 * Side panel from the inline-end edge. The page underneath stays put.
 * @param {{ open: boolean, title: string, onClose: () => void, children: import('react').ReactNode, footer?: import('react').ReactNode, inline?: boolean }} props
 */
export function Drawer({ open, title, onClose, children, footer, inline = false }) {
  // Every hook runs on every render, before the early return. useId() used to sit after
  // `if (!open) return null`, so opening a mounted Drawer threw React #310 and closing it #300
  // (F-092: "Add a rule", "Import list", "Gateway detail" took the whole console down).
  const { t } = useTranslation()
  const ref = useRef(null)
  const titleId = useId()
  useLayer(open && !inline, onClose, ref)
  if (!open) return null
  const tree = (
    <div className="fixed inset-0 z-50">
      <div className="absolute inset-0 bg-[var(--scrim)]" onClick={onClose} />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className="ksar-drawer absolute inset-y-0 end-0 flex w-full max-w-md flex-col border-s border-seam bg-panel text-ink outline-none"
      >
        <header className="flex items-center justify-between gap-3 border-b border-seam bg-panel-sunk px-5 py-4">
          <h2 id={titleId} className="text-lg font-semibold">
            {title}
          </h2>
          <button
            type="button"
            className="rounded-md p-1 text-ink-slate hover:bg-panel focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-petrol"
            aria-label={t('ksar.close')}
            onClick={onClose}
          >
            <XIcon className="size-4" aria-hidden />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? <footer className="flex justify-end gap-2 border-t border-seam bg-panel-sunk px-5 py-3">{footer}</footer> : null}
      </div>
    </div>
  )
  if (inline || typeof document === 'undefined') {
    return (
      <div role="dialog" aria-labelledby={titleId} className="max-w-md overflow-hidden rounded-lg border border-seam bg-panel text-ink">
        <header className="flex items-center justify-between gap-3 border-b border-seam bg-panel-sunk px-5 py-4">
          <h2 id={titleId} className="text-lg font-semibold">{title}</h2>
          <button type="button" className="rounded-md p-1 text-ink-slate" aria-label={t('ksar.close')} onClick={onClose}>
            <XIcon className="size-4" aria-hidden />
          </button>
        </header>
        <div className="px-5 py-4">{children}</div>
        {footer ? <footer className="flex justify-end gap-2 border-t border-seam bg-panel-sunk px-5 py-3">{footer}</footer> : null}
      </div>
    )
  }
  return createPortal(tree, document.body)
}
