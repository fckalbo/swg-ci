import { BrandMark } from '@/components/BrandLogo.jsx'
import { LocaleSwitcher } from '@/components/LocaleSwitcher.jsx'
import { useTranslation } from 'react-i18next'

function Brand() {
  const { t } = useTranslation('people')
  return (
    <div className="flex flex-col items-center gap-3 text-center">
      <BrandMark size={48} />
      <span className="text-sm font-semibold tracking-wide text-ink">{t('signIn.brandName', { defaultValue: 'Amastan' })}</span>
    </div>
  )
}

/**
 * Ksar sign-in shell (K01): centred card on bg-ground, outside the app layout.
 * @param {{ title: string, subtitle?: string, footer?: string, children: import('react').ReactNode }} props
 */
export function SignInLayout({ title, subtitle, footer, children }) {
  return (
    <div className="relative flex min-h-full flex-col items-center justify-center bg-ground px-4 py-10 text-ink">
      <div className="absolute top-4 end-4">
        <LocaleSwitcher />
      </div>
      <div className="w-full max-w-md">
        <Brand />
        <h1 className="mt-6 text-center text-xl font-semibold leading-snug text-ink">{title}</h1>
        {subtitle ? <p className="mt-2 text-center text-sm leading-relaxed text-ink-slate">{subtitle}</p> : null}
        <div className="mt-6">{children}</div>
        {footer ? <p className="mt-4 text-center font-mono text-xs text-ink-faint">{footer}</p> : null}
      </div>
    </div>
  )
}

export { Brand }
