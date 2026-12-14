import { useTranslation } from 'react-i18next'

/** Plain-language password policy shown before the admin types a new password. */
export function PasswordPolicyNotice() {
  const { t } = useTranslation('people')
  return (
    <div className="rounded-lg bg-petrol-wash px-4 py-3 text-ink" data-testid="password-policy-notice">
      <p className="text-sm font-semibold">{t('passwordPolicy.title')}</p>
      <ul className="mt-2 ms-4 list-disc space-y-1 text-[0.8125rem] text-ink-slate">
        <li>{t('passwordPolicy.minLength')}</li>
        <li>{t('passwordPolicy.notCommon')}</li>
        <li>{t('passwordPolicy.notUsername')}</li>
        <li>{t('passwordPolicy.maxBytes')}</li>
      </ul>
    </div>
  )
}
