import { useEffect, useRef } from 'react'

/**
 * Close row action menu on Escape or outside click; return focus to trigger.
 * @param {boolean} open
 * @param {() => void} onClose
 * @param {import('react').RefObject<HTMLButtonElement | null>} triggerRef
 */
export function useRowMenu(open, onClose, triggerRef) {
  const menuRef = useRef(null)

  useEffect(() => {
    if (!open) return undefined
    function onKey(e) {
      if (e.key === 'Escape') {
        onClose()
        triggerRef.current?.focus()
      }
    }
    function onPointer(e) {
      const target = e.target
      if (!(target instanceof Node)) return
      if (menuRef.current?.contains(target) || triggerRef.current?.contains(target)) return
      onClose()
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onPointer)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onPointer)
    }
  }, [open, onClose, triggerRef])

  return menuRef
}
