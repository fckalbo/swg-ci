import { useTranslation } from 'react-i18next'
import { State } from '@/components/ksar/State.jsx'

/**
 * Shown on a direct link to a module the edition has but that is switched off.
 * The module is turned on from the appliance's own console screen, never from here.
 * @param {{ module?: string }} props
 */
export default function ModuleOffPage({ module = 'ai_guard' }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-4 py-6" data-testid="module-off" data-module={module}>
      <State kind="empty" title={t('ai.off.title')}>
        <span className="block">{t('ai.off.body')}</span>
      </State>
    </div>
  )
}
