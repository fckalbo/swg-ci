import { Link, useLocation } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { cn } from '@/lib/utils'
import { halfLabel } from '@/features/access/halfStatus.js'

/**
 * Cross-links between cloud apps and internal apps with live outside-half status.
 * @param {{
 *   active: 'cloud' | 'internal' | 'matrix' | 'rules',
 *   outsideStatus?: string,
 *   internalStatus?: 'enforced'|'reporting_only'|'not_available'|'domain_acl'|string,
 *   lastApplied?: string | null
 * }} props
 */
export function AppsDomainChrome({ active, outsideStatus, internalStatus, lastApplied }) {
  const { t } = useTranslation('apps')
  const location = useLocation()
  const ht = (key) => t(`half.${key}`)
  const enforced = outsideStatus === 'enforced'
  const internalEnforced = internalStatus === 'enforced'
  const internalOff = !internalStatus || internalStatus === 'not_available'
  const internalDomainAcl = internalStatus === 'domain_acl'
  // domain_acl is not "watch only" — say so (review P3).
  const internalChip = internalOff
    ? t('chrome.notAvailable')
    : internalEnforced
      ? t('chrome.enforced')
      : internalDomainAcl
        ? t('chrome.domainAcl')
        : t('chrome.watchOnly')
  const links = [
    {
      id: 'cloud',
      to: '/apps/cloud',
      label: t('chrome.tabCloud'),
      chip: enforced ? t('chrome.enforced') : t('chrome.watchOnly'),
      chipTone: enforced ? 'allow' : 'neutral',
    },
    {
      id: 'internal',
      to: '/apps/internal',
      label: t('chrome.tabInternal'),
      chip: internalChip,
      chipTone: internalEnforced ? 'allow' : 'neutral',
    },
  ]

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-seam pb-3">
      <nav className="flex flex-wrap gap-1" aria-label={t('chrome.aria')}>
        {links.map((link) => {
          const current = location.pathname === link.to || active === link.id
          return (
            <Link
              key={link.id}
              to={link.to}
              aria-current={current ? 'page' : undefined}
              className={cn(
                'inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium',
                current ? 'bg-petrol-wash text-petrol' : 'text-ink-slate hover:bg-panel-sunk',
              )}
            >
              {link.label}
              <Chip tone={link.chipTone} className="text-[10px] uppercase tracking-wide">
                {link.chip}
              </Chip>
            </Link>
          )
        })}
      </nav>
      <div className="flex flex-wrap items-center gap-2 text-xs text-ink-slate">
        {active === 'cloud' || active === 'matrix' ? (
          <span>
            {enforced
              ? t('chrome.outsideEnforced', { label: halfLabel(outsideStatus, ht) })
              : t('chrome.outsideWatch', { label: halfLabel(outsideStatus, ht) })}
          </span>
        ) : null}
        {lastApplied ? (
          <span className="font-mono text-[11px]">
            {t('chrome.lastApplied', { at: String(lastApplied).slice(0, 16).replace('T', ' ') })}
          </span>
        ) : (
          <span>{t('chrome.neverApplied')}</span>
        )}
      </div>
    </div>
  )
}
