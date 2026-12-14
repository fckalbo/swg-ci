import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Dialog } from './Dialog.jsx'

/**
 * Asks before leaving a dirty form (Y24). Catches in-app link clicks and the browser close.
 * Back/forward is covered by the same click path when the browser shows a link; the tab close uses beforeunload.
 * @param {{ when: boolean, title?: string, description?: string }} props
 */
export function UnsavedChangesGuard({ when, title, description }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const nextRef = useRef('')

  useEffect(() => {
    if (!when) return undefined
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
  }, [when])

  return (
    <Dialog
      open={open}
      danger
      title={title || t('ksar.unsavedTitle')}
      description={description || t('ksar.unsavedDetail')}
      confirmLabel={t('ksar.leave')}
      cancelLabel={t('ksar.stay')}
      onClose={() => setOpen(false)}
      onConfirm={() => {
        const next = nextRef.current
        setOpen(false)
        if (next) navigate(next)
      }}
    />
  )
}
