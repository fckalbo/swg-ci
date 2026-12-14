import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { RecoveryCodesOnce } from './RecoveryCodesOnce.jsx'
import { classifyAuthError } from './parseAuthError.js'
import { totpRegenerateRecoveryRequest } from './signInApi.js'

/**
 * Replace recovery codes from the user menu (current one-time code only).
 * Once new codes are on screen the old ones are dead: the only exit is the
 * "I saved them" tick and Continue (no Cancel, Dialog Confirm, Escape, or outside click).
 * @param {{ open: boolean, onClose: () => void, isSso?: boolean }} props
 */
export function RegenerateRecoveryDialog({ open, onClose, isSso = false }) {
  const { t } = useTranslation('people')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [recoveryCodes, setRecoveryCodes] = useState(null)

  useEffect(() => {
    if (!open) {
      setCode('')
      setError('')
      setPending(false)
      setRecoveryCodes(null)
    }
  }, [open])

  if (isSso) {
    return (
      <Dialog
        open={open}
        title={t('signIn.regenerateRecoveryTitle')}
        description={t('signIn.ssoOwnsPassword')}
        onClose={onClose}
        onConfirm={onClose}
        confirmLabel={t('signIn.continueAfterRecovery')}
      />
    )
  }

  if (recoveryCodes) {
    // No Dialog chrome: Cancel / Confirm / Escape / scrim would abandon dead old codes.
    if (!open) return null
    return (
      <div
        className="fixed inset-0 z-[80] flex items-center justify-center overflow-y-auto bg-ground p-6"
        data-testid="regenerate-recovery-codes-fullscreen"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="regen-recovery-title"
      >
        <div className="w-full max-w-lg rounded-lg border border-seam bg-panel p-6 shadow-[var(--shadow-dialog)]">
          <h2 id="regen-recovery-title" className="mb-4 text-lg font-semibold text-ink">
            {t('signIn.regenerateRecoveryTitle')}
          </h2>
          <RecoveryCodesOnce
            codes={recoveryCodes}
            onContinue={() => {
              setRecoveryCodes(null)
              onClose()
            }}
          />
        </div>
      </div>
    )
  }

  return (
    <Dialog
      open={open}
      title={t('signIn.regenerateRecoveryTitle')}
      description={t('signIn.regenerateRecoveryBody')}
      onClose={() => !pending && onClose()}
      onConfirm={() => {
        setError('')
        setPending(true)
        void totpRegenerateRecoveryRequest({ totp_code: code.trim() })
          .then((data) => {
            const codes = Array.isArray(data?.recovery_codes) ? data.recovery_codes : []
            setRecoveryCodes(codes)
            setCode('')
          })
          .catch((err) => {
            const c = classifyAuthError(err)
            setError(c.detail || err?.response?.data?.detail || t('signIn.regenerateRecoveryFailed'))
          })
          .finally(() => setPending(false))
      }}
      confirmLabel={pending ? t('signIn.regenerateRecoveryWorking') : t('signIn.regenerateRecoveryConfirm')}
      confirmDisabled={pending || code.trim().length < 6}
    >
      <div className="flex flex-col gap-3">
        {error ? (
          <Notice tone="warning" title={t('signIn.errorTitle')}>
            {error}
          </Notice>
        ) : null}
        <Field
          id="regen-totp"
          label={t('signIn.oneTimeCode')}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          autoComplete="one-time-code"
          mono
        />
      </div>
    </Dialog>
  )
}
