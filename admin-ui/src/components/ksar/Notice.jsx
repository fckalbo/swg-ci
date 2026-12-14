import { cn } from '@/lib/utils'
import { useTranslation } from 'react-i18next'

const tones = {
  info: 'bg-petrol-wash text-ink',
  warning: 'bg-safe-wash text-ink',
  viewOnly: 'bg-petrol-wash text-ink',
}

/**
 * @param {{ tone?: 'info' | 'warning' | 'viewOnly', title?: string, children?: import('react').ReactNode, action?: import('react').ReactNode, roleName?: string }} props
 */
export function Notice({ tone = 'info', title, children, action, roleName }) {
  const { t } = useTranslation()
  const heading =
    title ||
    (tone === 'warning' ? t('ksar.warning') : tone === 'viewOnly' ? t('ksar.viewOnly') : t('ksar.info'))
  const body = children || (tone === 'viewOnly' ? t('ksar.viewOnlyDetail', { role: roleName || t('shell.rolePolicyEditor') }) : null)
  return (
    <div data-tone={tone} className={cn('flex flex-wrap items-center justify-between gap-3 rounded-lg px-4 py-3', tones[tone] || tones.info)} role={tone === 'warning' ? 'status' : undefined}>
      <div className="min-w-0">
        <p className="text-sm font-semibold">{heading}</p>
        {body ? <p className="mt-0.5 text-[0.8125rem] text-ink-slate">{body}</p> : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  )
}
