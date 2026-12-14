import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import {
  acknowledgeConsoleSecurityRecovery,
  getPendingConsoleSecurityRecovery,
  reissueConsoleSecurityRecovery,
} from '@/features/people/lib/adminAccountsApi.js'
import { classifyAuthError } from './parseAuthError.js'
import { RecoveryCodesOnce } from './RecoveryCodesOnce.jsx'

/**
 * Full-screen resume when auth-check says must_acknowledge_recovery (F-152).
 * Fetches server-held recovery codes for this session; acknowledge then sign-in.
 * If codes are gone, the only exit is reissue (TOTP) — never acknowledge without codes.
 */
export function MustAcknowledgeRecoveryGate() {
  const { t } = useTranslation('people')
  const { signOut, setMustAcknowledgeRecovery } = useAuth()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [codes, setCodes] = useState(null)
  const [error, setError] = useState('')
  const [pending, setPending] = useState(true)
  const [ackPending, setAckPending] = useState(false)
  const [reissueCode, setReissueCode] = useState('')
  const [reissuePending, setReissuePending] = useState(false)

  useEffect(() => {
    void qc.cancelQueries()
    const prev = qc.getDefaultOptions()
    qc.setDefaultOptions({
      ...prev,
      queries: { ...(prev.queries || {}), refetchInterval: false },
    })
    return () => {
      qc.setDefaultOptions(prev)
    }
  }, [qc])

  useEffect(() => {
    let cancelled = false
    async function load() {
      setPending(true)
      setError('')
      try {
        const data = await getPendingConsoleSecurityRecovery()
        if (cancelled) return
        const list = Array.isArray(data?.recovery_codes) ? data.recovery_codes : []
        setCodes(list)
      } catch (err) {
        if (cancelled) return
        const c = classifyAuthError(err)
        setError(c.detail || err?.response?.data?.detail || t('signIn.enrolCompleteFailed'))
        setCodes([])
      } finally {
        if (!cancelled) setPending(false)
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [t])

  async function onAcknowledge() {
    if (!codes?.length) return
    setAckPending(true)
    setError('')
    try {
      await acknowledgeConsoleSecurityRecovery()
      setMustAcknowledgeRecovery?.(false)
      try {
        await signOut?.()
      } catch {
        // ignore
      }
      navigate('/login', { replace: true })
    } catch (err) {
      const c = classifyAuthError(err)
      setError(c.detail || err?.response?.data?.detail || t('consoleSecurity.saveFailed'))
      setAckPending(false)
    }
  }

  async function onReissue(e) {
    e?.preventDefault?.()
    const code = reissueCode.trim()
    if (!code || reissuePending) return
    setReissuePending(true)
    setError('')
    try {
      const data = await reissueConsoleSecurityRecovery({ totp_code: code })
      const list = Array.isArray(data?.recovery_codes) ? data.recovery_codes : []
      if (!list.length) {
        setError(t('consoleSecurity.reissueFailed'))
        setReissuePending(false)
        return
      }
      setCodes(list)
      setReissueCode('')
      setReissuePending(false)
    } catch (err) {
      const c = classifyAuthError(err)
      setError(c.detail || err?.response?.data?.detail || t('consoleSecurity.reissueFailed'))
      setReissuePending(false)
    }
  }

  if (pending) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-ground p-6">
        <State kind="skeleton" title={t('consoleSecurity.recoveryTitle')} />
      </div>
    )
  }

  return (
    <div
      className="fixed inset-0 z-[80] flex items-center justify-center overflow-y-auto bg-ground p-6"
      data-testid="must-acknowledge-recovery-gate"
    >
      <div className="w-full max-w-lg rounded-lg border border-seam bg-panel p-6 shadow-[var(--shadow-dialog)]">
        {error ? (
          <Notice tone="warning" title={t('signIn.errorTitle')}>
            {error}
          </Notice>
        ) : null}
        {codes?.length ? (
          <RecoveryCodesOnce
            codes={codes}
            title={t('consoleSecurity.recoveryTitle')}
            onContinue={() => {
              if (!ackPending) void onAcknowledge()
            }}
          />
        ) : (
          <div className="flex flex-col gap-4" data-testid="recovery-reissue">
            <Notice tone="warning" title={t('consoleSecurity.recoveryMissingTitle')}>
              {t('consoleSecurity.recoveryMissingBody')}
            </Notice>
            <form className="flex flex-col gap-3" onSubmit={(ev) => void onReissue(ev)}>
              <Field
                label={t('consoleSecurity.reissueCodeLabel')}
                name="reissue-totp"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={reissueCode}
                onChange={(e) => setReissueCode(e.target.value)}
              />
              <Button type="submit" disabled={!reissueCode.trim() || reissuePending}>
                {reissuePending ? t('consoleSecurity.saving') : t('consoleSecurity.reissueAction')}
              </Button>
            </form>
          </div>
        )}
      </div>
    </div>
  )
}
