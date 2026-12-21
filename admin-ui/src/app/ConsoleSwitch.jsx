import { Navigate, Outlet } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useConsoleW8 } from '@/app/consoleW8.js'

function Waiting() {
  const { t } = useTranslation()
  return (
    <div className="p-8 text-sm text-ink-slate" role="status">
      {t('shell.loadingSession')}
    </div>
  )
}

/**
 * One element when the W8 console is on, another when it is off or not known (fail closed).
 * @param {{ on: import('react').ReactNode, off: import('react').ReactNode }} props
 */
export function ConsoleSwitch({ on, off }) {
  const state = useConsoleW8()
  if (!state.ready) return <Waiting />
  return state.on ? on : off
}

/** Layout route for pages that exist only in the W8 console: off, they lead to "/". */
export function W8Only() {
  const state = useConsoleW8()
  if (!state.ready) return <Waiting />
  return state.on ? <Outlet /> : <Navigate to="/" replace />
}
