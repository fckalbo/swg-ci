import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { SetupShell } from '@/features/setup/components/SetupShell.jsx'
import { SetupStepRail } from '@/features/setup/components/SetupStepRail.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'

/**
 * Mocked static setup chrome for light / dark / ar-SA capture (DEV route only).
 * @param {{ theme?: 'light' | 'dark', locale?: 'en-US' | 'ar-SA' }} props
 */
export default function SetupScreenshotHarness({ theme = 'light', locale = 'en-US' }) {
  const { i18n, t } = useTranslation('setup')

  useEffect(() => {
    void i18n.changeLanguage(locale)
    if (locale === 'ar-SA') {
      document.documentElement.setAttribute('dir', 'rtl')
      document.documentElement.setAttribute('lang', 'ar')
    } else {
      document.documentElement.setAttribute('dir', 'ltr')
      document.documentElement.setAttribute('lang', 'en')
    }
    if (theme === 'dark') document.documentElement.classList.add('dark')
    else document.documentElement.classList.remove('dark')
    return () => {
      document.documentElement.classList.remove('dark')
      document.documentElement.setAttribute('dir', 'ltr')
    }
  }, [theme, locale, i18n])

  return (
    <HarnessFrame data-testid="setup-screenshot-harness" data-theme={theme} data-locale={locale} className="min-h-dvh">
      <SetupShell
        applianceLabel={t('shell.defaultAppliance')}
        sidebar={<SetupStepRail activeStep="people" summaries={{ license: t('license.activated') }} />}
      >
        <p className="text-ink-slate text-xs">{t('steps.of', { step: 3 })}</p>
        <h1 className="text-2xl font-semibold">{t('people.title')}</h1>
        <p className="text-ink-slate text-sm">{t('people.lead')}</p>
        <Notice tone="info" title={t('people.testOkTitle')}>
          {t('people.testOkBody')}
        </Notice>
        <p className="text-ink-slate text-xs">{t('people.peopleCountGap')}</p>
        <Chip tone="neutral">{t('people.groupsSummary', { groups: 12 })}</Chip>
      </SetupShell>
    </HarnessFrame>
  )
}

/** @param {import('react').HTMLAttributes<HTMLDivElement>} props */
function HarnessFrame({ children, ...rest }) {
  return <div {...rest}>{children}</div>
}
