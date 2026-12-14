import { useTranslation } from 'react-i18next'
import { Field } from '@/components/ksar/Field.jsx'

/**
 * One field for a one-time code or a recovery code, with a plain-language switch.
 * @param {{
 *   mode: 'totp' | 'recovery',
 *   onModeChange: (mode: 'totp' | 'recovery') => void,
 *   value: string,
 *   onChange: (value: string) => void,
 *   disabled?: boolean,
 *   id?: string,
 * }} props
 */
export function OneTimeCodeField({ mode, onModeChange, value, onChange, disabled = false, id = 'swg-one-time' }) {
  const { t } = useTranslation('people')
  const recovery = mode === 'recovery'
  return (
    <div className="flex flex-col gap-2">
      <Field
        id={id}
        label={recovery ? t('signIn.recoveryCode') : t('signIn.oneTimeCode')}
        name={recovery ? 'recovery_code' : 'totp_code'}
        inputMode={recovery ? 'text' : 'numeric'}
        autoComplete={recovery ? 'off' : 'one-time-code'}
        mono
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
        hint={recovery ? t('signIn.recoveryCodeHint') : t('signIn.oneTimeCodeHint')}
      />
      <button
        type="button"
        className="self-start text-sm text-petrol underline-offset-2 hover:underline disabled:opacity-50"
        disabled={disabled}
        onClick={() => onModeChange(recovery ? 'totp' : 'recovery')}
      >
        {recovery ? t('signIn.useOneTimeCode') : t('signIn.useRecoveryCode')}
      </button>
    </div>
  )
}
