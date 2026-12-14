import { AlertCircleIcon, InboxIcon, LockIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from './Button.jsx'

/**
 * Empty, error, locked and skeleton states. Loading is skeleton rows, never a spinner.
 * @param {{
 *   kind?: 'empty' | 'error' | 'locked' | 'skeleton',
 *   title?: string,
 *   children?: import('react').ReactNode,
 *   actionLabel?: string,
 *   onAction?: () => void,
 * }} props
 */
export function State({ kind = 'empty', title, children, actionLabel, onAction }) {
  const { t } = useTranslation()
  if (kind === 'skeleton') {
    return (
      <div role="status" aria-busy="true" aria-label={t('ksar.loading')} className="flex flex-col gap-2 p-2">
        {[0, 1, 2, 3].map((row) => (
          <div key={row} className="h-9 animate-pulse rounded-md bg-panel-sunk" />
        ))}
      </div>
    )
  }
  const defaults = {
    empty: t('ksar.emptyTitle'),
    error: t('ksar.errorTitle'),
    locked: t('ksar.lockedTitle'),
  }
  const detail = {
    empty: null,
    error: t('ksar.errorDetail'),
    locked: t('ksar.lockedDetail'),
  }
  const Icon = kind === 'error' ? AlertCircleIcon : kind === 'locked' ? LockIcon : InboxIcon
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-10 text-center" role={kind === 'error' ? 'alert' : 'status'} data-kind={kind}>
      <span className="ksar-arch border border-seam-strong bg-panel-sunk text-ink-slate" aria-hidden>
        <Icon className="size-5" />
      </span>
      <h2 className="text-base font-semibold text-ink">{title || defaults[kind]}</h2>
      <p className="max-w-md text-sm leading-relaxed text-ink-slate">{children || detail[kind]}</p>
      {onAction ? (
        <Button variant={kind === 'error' ? 'secondary' : 'primary'} onClick={onAction}>
          {actionLabel || (kind === 'error' ? t('ksar.tryAgain') : t('ksar.confirm'))}
        </Button>
      ) : null}
    </div>
  )
}
