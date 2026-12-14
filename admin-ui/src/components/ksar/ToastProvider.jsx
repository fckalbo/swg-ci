import { createContext, useCallback, useContext, useMemo, useState } from 'react'
import { Toast } from './Toast.jsx'

const ToastContext = createContext(null)

/**
 * @typedef {{ message: string, actionLabel?: string, onAction?: () => void }} ToastOptions
 */

/**
 * One toast at a time, for saves and undo.
 * @param {{ children: import('react').ReactNode }} props
 */
export function ToastProvider({ children }) {
  const [toast, setToast] = useState(/** @type {(ToastOptions & { id: number }) | null} */ (null))
  const dismiss = useCallback(() => setToast(null), [])
  const showToast = useCallback((message, options = {}) => {
    setToast({ message, actionLabel: options.actionLabel, onAction: options.onAction, id: Date.now() })
  }, [])
  const value = useMemo(() => showToast, [showToast])
  return (
    <ToastContext.Provider value={value}>
      {children}
      <Toast
        open={Boolean(toast)}
        message={toast?.message || ''}
        actionLabel={toast?.actionLabel}
        onAction={
          toast?.onAction
            ? () => {
                toast.onAction?.()
                dismiss()
              }
            : undefined
        }
        onClose={dismiss}
      />
    </ToastContext.Provider>
  )
}

/** @returns {(message: string, options?: { actionLabel?: string, onAction?: () => void }) => void} */
export function useToast() {
  const show = useContext(ToastContext)
  if (!show) {
    throw new Error('useToast must be used inside ToastProvider')
  }
  return show
}
