import { useTranslation } from 'react-i18next'
import { Segmented } from '@/components/ksar/Segmented.jsx'

/**
 * @param {{
 *   views: import('./catalog.js').RoleViewId[],
 *   value: import('./catalog.js').RoleViewId,
 *   onChange: (id: import('./catalog.js').RoleViewId) => void,
 * }} props
 */
export function ViewSwitcher({ views, value, onChange }) {
  const { t } = useTranslation('views')
  if (views.length < 2) return null
  return (
    <Segmented
      label={t('switcher.label')}
      value={value}
      onChange={(v) => onChange(/** @type {import('./catalog.js').RoleViewId} */ (v))}
      options={views.map((id) => ({
        value: id,
        label: t(`views.${id}.short`),
      }))}
    />
  )
}
