import { useSyncExternalStore } from 'react'
import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { readAdvancedNavVisible, subscribeAdvancedNav } from './lib/advancedNavStorage.js'

/**
 * Standard page with the Advanced chip and X01 notice when the rail toggle is off.
 */
export function AdvancedStandardPage({ actions, notice, children, ...rest }) {
  const { t } = useTranslation('advanced')
  const advancedVisible = useSyncExternalStore(
    subscribeAdvancedNav,
    () => readAdvancedNavVisible(false),
    () => false,
  )

  return (
    <StandardPage
      {...rest}
      notice={
        <>
          {!advancedVisible ? (
            <Notice tone="info" title={t('rail.hiddenTitle')} data-testid="advanced-nav-off-notice">
              {t('rail.hiddenBody')}
            </Notice>
          ) : null}
          {notice}
        </>
      }
      actions={
        <>
          {actions}
          <Chip tone="neutral">{t('badge')}</Chip>
        </>
      }
    >
      {children}
    </StandardPage>
  )
}
