import { useEffect } from 'react'

/**
 * Focus trap, Escape to close, and scroll lock for drawers and dialogs.
 * @param {boolean} open
 * @param {() => void} onClose
 * @param {import('react').RefObject<HTMLElement | null>} ref
 */
export function useLayer(open, onClose, ref) {
  useEffect(() => {
    if (!open || typeof document === 'undefined') return undefined
    const node = ref.current
    if (!node) return undefined

    function focusables() {
      return [...node.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')].filter(
        (el) => !el.hasAttribute('disabled') && el.getAttribute('aria-hidden') !== 'true',
      )
    }

    const preferred = node.querySelector('[data-autofocus]')
    const first = preferred || focusables()[0] || node
    if (first instanceof HTMLElement) first.focus()

    function onKey(event) {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.key !== 'Tab') return
      const items = focusables()
      if (!items.length) {
        event.preventDefault()
        return
      }
      const firstEl = items[0]
      const lastEl = items[items.length - 1]
      if (event.shiftKey && document.activeElement === firstEl) {
        event.preventDefault()
        lastEl.focus()
      } else if (!event.shiftKey && document.activeElement === lastEl) {
        event.preventDefault()
        firstEl.focus()
      }
    }

    const previous = document.activeElement
    document.addEventListener('keydown', onKey)
    const prevOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.removeEventListener('keydown', onKey)
      document.body.style.overflow = prevOverflow
      if (previous instanceof HTMLElement) previous.focus()
    }
  }, [open, onClose, ref])
}
