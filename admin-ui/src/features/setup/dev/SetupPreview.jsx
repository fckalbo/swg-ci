import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import SetupWizardPage from '@/features/setup/SetupWizardPage.jsx'

/**
 * Dev harness for S10 (dark) and S11 (Arabic RTL) screenshots — route is DEV-only in App.jsx.
 * @param {{ mode?: 'dark' | 'rtl' }} props
 */
export default function SetupPreview({ mode = 'dark' }) {
  const { i18n, t } = useTranslation('setup')
  useEffect(() => {
    const prevLang = i18n.language
    if (mode === 'rtl') {
      void i18n.changeLanguage('ar-SA')
      document.documentElement.setAttribute('dir', 'rtl')
      document.documentElement.setAttribute('lang', 'ar')
    } else if (mode === 'dark') {
      document.documentElement.classList.add('dark')
    }
    return () => {
      document.documentElement.classList.remove('dark')
      if (mode === 'rtl') {
        document.documentElement.removeAttribute('dir')
        document.documentElement.removeAttribute('lang')
        void i18n.changeLanguage(prevLang)
      }
    }
  }, [mode, i18n])

  return (
    <div data-testid="setup-preview" data-mode={mode} className="min-h-dvh">
      <p className="text-ink-slate sr-only">{t('dev.previewNote')}</p>
      <SetupWizardPage />
    </div>
  )
}
