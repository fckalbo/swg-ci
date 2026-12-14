import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '@/app/AuthContext.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { Field } from '@/components/ksar/Field.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Toggle } from '@/components/ksar/Toggle.jsx'
import { RecoveryCodesOnce } from '@/features/auth/RecoveryCodesOnce.jsx'
import { classifyAuthError } from '@/features/auth/parseAuthError.js'
import {
  acknowledgeConsoleSecurityRecovery,
  beginConsoleSecurityEnrolment,
  getConsoleSecurity,
  getPendingConsoleSecurityRecovery,
  putConsoleSecurity,
} from '../lib/adminAccountsApi.js'

/**
 * Two-step sign-in console setting (superadmin, local interactive session).
 * Same-step enrolment uses a server-minted secret; recovery acknowledgement
 * ends the must-acknowledge session before returning to sign-in.
 */
export function ConsoleSecurityPanel() {
  const { t } = useTranslation('people')
  const { user, signOut, mustAcknowledgeRecovery, setMustAcknowledgeRecovery } = useAuth()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const isSso = user?.method === 'sso'

  const [confirmOn, setConfirmOn] = useState(false)
  const [confirmOff, setConfirmOff] = useState(false)
  const [code, setCode] = useState('')
  const [enrolSecret, setEnrolSecret] = useState('')
  const [otpauthUri, setOtpauthUri] = useState('')
  const [enrolCode, setEnrolCode] = useState('')
  const [needsEnrol, setNeedsEnrol] = useState(false)
  const [enrolLoading, setEnrolLoading] = useState(false)
  const [recoveryCodes, setRecoveryCodes] = useState(null)
  const [mustAcknowledge, setMustAcknowledge] = useState(false)
  const [actionError, setActionError] = useState('')
  const [ackPending, setAckPending] = useState(false)
  const [resumeLoading, setResumeLoading] = useState(Boolean(mustAcknowledgeRecovery))

  const pauseBackground = Boolean((recoveryCodes?.length && mustAcknowledge) || mustAcknowledgeRecovery)

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['admin', 'console-security'],
    queryFn: getConsoleSecurity,
    enabled: !isSso && !pauseBackground,
  })

  // F-152: reload while must-acknowledge → re-fetch server-held codes for this session.
  useEffect(() => {
    if (!mustAcknowledgeRecovery || isSso) {
      setResumeLoading(false)
      return undefined
    }
    let cancelled = false
    async function resume() {
      setResumeLoading(true)
      setActionError('')
      try {
        const pending = await getPendingConsoleSecurityRecovery()
        if (cancelled) return
        const codes = Array.isArray(pending?.recovery_codes) ? pending.recovery_codes : []
        if (codes.length) {
          setRecoveryCodes(codes)
          setMustAcknowledge(true)
        }
      } catch (err) {
        if (cancelled) return
        const c = classifyAuthError(err)
        setActionError(c.detail || err?.response?.data?.detail || t('consoleSecurity.saveFailed'))
      } finally {
        if (!cancelled) setResumeLoading(false)
      }
    }
    void resume()
    return () => {
      cancelled = true
    }
  }, [mustAcknowledgeRecovery, isSso, t])

  // Stop notification / other background polls while recovery codes are on screen.
  useEffect(() => {
    if (!pauseBackground) return undefined
    void qc.cancelQueries()
    const prev = qc.getDefaultOptions()
    qc.setDefaultOptions({
      ...prev,
      queries: { ...(prev.queries || {}), refetchInterval: false },
    })
    return () => {
      qc.setDefaultOptions(prev)
    }
  }, [pauseBackground, qc])

  const enabled = Boolean(data?.two_step_signin_enabled)

  useEffect(() => {
    if (!confirmOn) {
      setCode('')
      setEnrolCode('')
      setEnrolSecret('')
      setOtpauthUri('')
      setNeedsEnrol(false)
      setActionError('')
    }
  }, [confirmOn])

  useEffect(() => {
    if (!confirmOff) {
      setCode('')
      setActionError('')
    }
  }, [confirmOff])

  async function startServerEnrol() {
    setEnrolLoading(true)
    setActionError('')
    try {
      const dataEnrol = await beginConsoleSecurityEnrolment()
      setEnrolSecret(String(dataEnrol?.secret || ''))
      setOtpauthUri(String(dataEnrol?.otpauth_uri || ''))
      setNeedsEnrol(true)
    } catch (err) {
      const c = classifyAuthError(err)
      setActionError(c.detail || err?.response?.data?.detail || t('consoleSecurity.saveFailed'))
    } finally {
      setEnrolLoading(false)
    }
  }

  const mut = useMutation({
    mutationFn: putConsoleSecurity,
    onSuccess: (res) => {
      setConfirmOn(false)
      setConfirmOff(false)
      const codes = Array.isArray(res?.recovery_codes) ? res.recovery_codes : null
      if (codes?.length) {
        setRecoveryCodes(codes)
        setMustAcknowledge(Boolean(res?.must_acknowledge))
        // Do not invalidate while codes are shown — background 403/401 would wipe them.
      } else {
        qc.invalidateQueries({ queryKey: ['admin', 'console-security'] })
      }
      setCode('')
      setEnrolCode('')
      setEnrolSecret('')
      setOtpauthUri('')
    },
    onError: (err) => {
      const c = classifyAuthError(err)
      const detail = c.detail || err?.response?.data?.detail || err?.message || t('consoleSecurity.saveFailed')
      if (String(detail).toLowerCase().includes('same-step') || String(detail).toLowerCase().includes('enrol')) {
        setNeedsEnrol(true)
        if (!enrolSecret) void startServerEnrol()
      }
      setActionError(typeof detail === 'string' ? detail : t('consoleSecurity.saveFailed'))
    },
  })

  async function onAcknowledge() {
    setAckPending(true)
    setActionError('')
    try {
      if (mustAcknowledge || mustAcknowledgeRecovery) {
        await acknowledgeConsoleSecurityRecovery()
      }
      setRecoveryCodes(null)
      setMustAcknowledge(false)
      setMustAcknowledgeRecovery?.(false)
      try {
        await signOut?.()
      } catch {
        // ignore
      }
      navigate('/login', { replace: true })
    } catch (err) {
      const c = classifyAuthError(err)
      setActionError(c.detail || err?.response?.data?.detail || t('consoleSecurity.saveFailed'))
      setAckPending(false)
    }
  }

  if (isSso) {
    return (
      <Notice tone="info" title={t('consoleSecurity.ssoTitle')}>
        {t('consoleSecurity.ssoBody')}
      </Notice>
    )
  }

  if (resumeLoading) {
    return <State kind="skeleton" title={t('consoleSecurity.recoveryTitle')} />
  }

  if (recoveryCodes) {
    return (
      <div
        className="fixed inset-0 z-[80] flex items-center justify-center overflow-y-auto bg-ground p-6"
        data-testid="console-security-recovery-fullscreen"
      >
        <div className="w-full max-w-lg rounded-lg border border-seam bg-panel p-6 shadow-[var(--shadow-dialog)]">
          {actionError ? (
            <Notice tone="warning" title={t('signIn.errorTitle')}>
              {actionError}
            </Notice>
          ) : null}
          <RecoveryCodesOnce
            codes={recoveryCodes}
            title={t('consoleSecurity.recoveryTitle')}
            onContinue={() => {
              if (!ackPending) void onAcknowledge()
            }}
          />
        </div>
      </div>
    )
  }

  if (isPending) return <State kind="skeleton" title={t('consoleSecurity.title')} />
  if (isError) {
    return (
      <State kind="error" title={t('consoleSecurity.loadError')} onAction={() => refetch()}>
        {error?.message}
      </State>
    )
  }

  return (
    <div className="flex flex-col gap-4" data-testid="console-security-panel">
      <p className="text-sm text-ink-slate">{t('consoleSecurity.subtitle')}</p>
      <div className="flex items-center justify-between gap-4 rounded-lg border border-seam bg-panel p-4">
        <div>
          <p className="text-sm font-medium text-ink">{t('consoleSecurity.toggleLabel')}</p>
          <p className="text-xs text-ink-faint">{enabled ? t('consoleSecurity.onHint') : t('consoleSecurity.offHint')}</p>
        </div>
        <Toggle
          checked={enabled}
          onChange={(next) => {
            if (next && !enabled) setConfirmOn(true)
            else if (!next && enabled) setConfirmOff(true)
          }}
          label={enabled ? t('consoleSecurity.on') : t('consoleSecurity.off')}
        />
      </div>

      <Dialog
        open={confirmOn}
        title={t('consoleSecurity.enableTitle')}
        description={t('consoleSecurity.enableBody')}
        onClose={() => !mut.isPending && setConfirmOn(false)}
        onConfirm={() => {
          setActionError('')
          const body = { two_step_signin_enabled: true }
          if (needsEnrol) {
            body.enrollment_totp_code = enrolCode.trim()
          } else {
            body.totp_code = code.trim()
          }
          mut.mutate(body)
        }}
        confirmLabel={mut.isPending ? t('consoleSecurity.saving') : t('consoleSecurity.enableConfirm')}
        confirmDisabled={
          mut.isPending ||
          enrolLoading ||
          (needsEnrol ? enrolCode.trim().length < 6 || !enrolSecret : code.trim().length < 6)
        }
        inline
      >
        <div className="flex flex-col gap-3">
          {actionError ? <p className="text-sm text-block">{actionError}</p> : null}
          {!needsEnrol ? (
            <>
              <Field
                id="cs-code-on"
                label={t('signIn.oneTimeCode')}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                autoComplete="one-time-code"
                mono
              />
              <button
                type="button"
                className="self-start text-sm text-petrol underline-offset-2 hover:underline"
                disabled={enrolLoading}
                onClick={() => void startServerEnrol()}
              >
                {enrolLoading ? t('consoleSecurity.enrolLoading') : t('consoleSecurity.needEnrolLink')}
              </button>
            </>
          ) : (
            <>
              <Notice tone="info" title={t('consoleSecurity.enrolNowTitle')}>
                {t('consoleSecurity.enrolNowBody')}
              </Notice>
              <p className="break-all font-mono text-xs" dir="ltr" data-testid="cs-enrol-secret">
                {enrolSecret}
              </p>
              <a className="break-all font-mono text-xs text-petrol underline" href={otpauthUri} dir="ltr">
                {otpauthUri}
              </a>
              <Field
                id="cs-enrol-code"
                label={t('signIn.oneTimeCode')}
                value={enrolCode}
                onChange={(e) => setEnrolCode(e.target.value)}
                autoComplete="one-time-code"
                mono
              />
            </>
          )}
        </div>
      </Dialog>

      <Dialog
        open={confirmOff}
        title={t('consoleSecurity.disableTitle')}
        description={t('consoleSecurity.disableBody')}
        danger
        onClose={() => !mut.isPending && setConfirmOff(false)}
        onConfirm={() => {
          setActionError('')
          mut.mutate({ two_step_signin_enabled: false, totp_code: code.trim() })
        }}
        confirmLabel={mut.isPending ? t('consoleSecurity.saving') : t('consoleSecurity.disableConfirm')}
        confirmDisabled={mut.isPending || code.trim().length < 6}
        inline
      >
        {actionError ? <p className="mb-2 text-sm text-block">{actionError}</p> : null}
        <Field
          id="cs-code-off"
          label={t('signIn.oneTimeCode')}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          autoComplete="one-time-code"
          mono
        />
      </Dialog>
    </div>
  )
}
