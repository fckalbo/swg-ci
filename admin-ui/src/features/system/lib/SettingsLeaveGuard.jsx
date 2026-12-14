import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { UnsavedLeaveDialog } from './UnsavedLeaveDialog.jsx'

/**
 * Y24 — intercept in-app navigation when dirty; list changes; save and leave or discard.
 * @param {{
 *   dirty: boolean,
 *   changes?: string[],
 *   onSaveAndLeave?: () => void | Promise<void>,
 *   saving?: boolean,
 * }} props
 */
export function SettingsLeaveGuard({ dirty, changes = [], onSaveAndLeave, saving = false }) {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const nextRef = useRef('')
  const leaveAfterSaveRef = useRef(false)

  useEffect(() => {
    if (!dirty) return undefined
    function onClick(event) {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const target = event.target
      if (!(target instanceof Element)) return
      const link = target.closest('a[href]')
      if (!link || link.getAttribute('target') === '_blank') return
      const href = link.getAttribute('href') || ''
      if (!href || href.startsWith('#')) return
      let url
      try {
        url = new URL(link.href, window.location.href)
      } catch {
        return
      }
      if (url.origin !== window.location.origin) return
      const next = `${url.pathname}${url.search}${url.hash}`
      const here = `${window.location.pathname}${window.location.search}${window.location.hash}`
      if (next === here) return
      event.preventDefault()
      event.stopPropagation()
      nextRef.current = next
      setOpen(true)
    }
    function onBeforeUnload(event) {
      event.preventDefault()
      event.returnValue = ''
    }
    document.addEventListener('click', onClick, true)
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => {
      document.removeEventListener('click', onClick, true)
      window.removeEventListener('beforeunload', onBeforeUnload)
    }
  }, [dirty])

  async function finishLeave() {
    const next = nextRef.current
    setOpen(false)
    nextRef.current = ''
    if (next) navigate(next)
  }

  return (
    <UnsavedLeaveDialog
      open={open}
      changes={changes}
      saving={saving}
      onClose={() => {
        leaveAfterSaveRef.current = false
        setOpen(false)
      }}
      onLeave={() => finishLeave()}
      onSaveAndLeave={
        onSaveAndLeave
          ? async () => {
              leaveAfterSaveRef.current = true
              await onSaveAndLeave()
              if (leaveAfterSaveRef.current) await finishLeave()
            }
          : undefined
      }
    />
  )
}
