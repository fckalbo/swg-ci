import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { State } from '@/components/ksar/State.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

/**
 * @param {{ roleLabelKey: string, titleKey: string, bodyKey: string, pageTitleKey: string, pageSubtitleKey?: string, honesty?: string }} props
 */
export function AdvancedNotAllowed({ roleLabelKey, titleKey, bodyKey, pageTitleKey, pageSubtitleKey, honesty }) {
  const { t } = useTranslation('advanced')
  return (
    <AdvancedStandardPage title={t(pageTitleKey)} subtitle={pageSubtitleKey ? t(pageSubtitleKey) : undefined} honesty={honesty ? t(honesty) : undefined}>
      <State kind="locked" title={t(titleKey, { role: t(roleLabelKey) })}>
        {t(bodyKey)}{' '}
        <Link to="/settings/appearance" className="font-medium text-petrol underline-offset-4 hover:underline">
          {t('notAllowed.appearanceLink')}
        </Link>
      </State>
    </AdvancedStandardPage>
  )
}
