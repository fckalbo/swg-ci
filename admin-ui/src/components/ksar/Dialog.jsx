import { useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { Button } from './Button.jsx'
import { Field } from './Field.jsx'
import { useLayer } from './useLayer.js'

/**
 * Typed confirmation must match exactly (the site name, for example).
 * @param {string} typed
 * @param {string | undefined} expected
 */
export function confirmationMatches(typed, expected) {
  if (!expected) return true
  return typed === expected
}

/**
 * Confirmation dialog. Pass `confirmText` to require the operator to type that word.
 * @param {{
 *   open: boolean,
 *   title: string,
 *   description?: string,
 *   onClose: () => void,
 *   onConfirm?: () => void,
 *   confirmLabel?: string,
 *   cancelLabel?: string,
 *   confirmText?: string,
 *   confirmDisabled?: boolean,
 *   danger?: boolean,
 *   inline?: boolean,
 *   children?: import('react').ReactNode,
 * }} props
 */
export function Dialog({
  open,
  title,
  description,
  onClose,
  onConfirm,
  confirmLabel,
  cancelLabel,
  confirmText,
  confirmDisabled = false,
  danger = false,
  inline = false,
  children,
}) {
  const { t } = useTranslation()
  const ref = useRef(null)
  const titleId = useId()
  const descId = useId()
  const [typed, setTyped] = useState('')
  useEffect(() => {
    if (open) setTyped('')
  }, [open])
  useLayer(open && !inline, onClose, ref)
  if (!open) return null
  const ready = confirmationMatches(typed, confirmText) && !confirmDisabled
  const tree = (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-[var(--scrim)]" onClick={onClose} />
      <div
        ref={ref}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        tabIndex={-1}
        className="ksar-dialog relative z-10 w-full max-w-md rounded-[10px] border border-seam bg-panel p-5 text-ink outline-none"
      >
        <h2 id={titleId} className="text-lg font-semibold">
          {title}
        </h2>
        {description ? (
          <p id={descId} className="mt-2 text-sm leading-relaxed text-ink-slate">
            {description}
          </p>
        ) : null}
        {children ? <div className="mt-4">{children}</div> : null}
        {confirmText ? (
          <div className="mt-4">
            <Field
              id={`${titleId}-confirm`}
              label={t('ksar.typeToConfirm', { word: confirmText })}
              mono
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
              data-autofocus="true"
              autoComplete="off"
            />
          </div>
        ) : null}
        {onConfirm ? (
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>
              {cancelLabel || t('ksar.cancel')}
            </Button>
            <Button
              variant={danger ? 'danger' : 'primary'}
              disabled={!ready}
              onClick={() => {
                if (!ready) return
                onConfirm()
              }}
            >
              {confirmLabel || t('ksar.confirm')}
            </Button>
          </div>
        ) : null}
      </div>
    </div>
  )
  if (inline || typeof document === 'undefined') {
    return (
      <div
        role="alertdialog"
        aria-modal="false"
        aria-labelledby={titleId}
        className="ksar-dialog w-full max-w-md rounded-[10px] border border-seam bg-panel p-5 text-ink"
      >
        <h2 id={titleId} className="text-lg font-semibold">{title}</h2>
        {description ? <p className="mt-2 text-sm leading-relaxed text-ink-slate">{description}</p> : null}
        {children ? <div className="mt-4">{children}</div> : null}
        {confirmText ? (
          <div className="mt-4">
            <Field id={`${titleId}-confirm-inline`} label={t('ksar.typeToConfirm', { word: confirmText })} mono value={typed} onChange={(event) => setTyped(event.target.value)} autoComplete="off" />
          </div>
        ) : null}
        {onConfirm ? (
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>{cancelLabel || t('ksar.cancel')}</Button>
            <Button variant={danger ? 'danger' : 'primary'} disabled={!ready} onClick={() => ready && onConfirm()}>{confirmLabel || t('ksar.confirm')}</Button>
          </div>
        ) : null}
      </div>
    )
  }
  return createPortal(tree, document.body)
}
