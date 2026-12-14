import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { grantChipTone, grantEffectKey } from '@/features/apps/lib/grantLabels.js'

/**
 * @param {{ effect: 'allow'|'block'|'none', enforced: boolean, disabled?: boolean, onClick?: () => void, className?: string }} props
 */
export function GrantCycleButton({ effect, enforced, disabled, onClick, className }) {
  const { t } = useTranslation('apps')
  const key = grantEffectKey(effect, enforced)
  const label = t(`grant.${key}`)
  const tone = grantChipTone(effect, enforced)
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      title={t('grant.cycleHint')}
      aria-label={label}
      className={className}
    >
      {effect === 'none' ? (
        <span className="text-ink-slate">—</span>
      ) : (
        <Chip tone={tone}>{label}</Chip>
      )}
    </button>
  )
}
