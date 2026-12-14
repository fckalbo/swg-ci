import { useTranslation } from 'react-i18next'
import { Dialog } from '@/components/ksar/Dialog.jsx'

/**
 * @param {{
 *   checkOpen: boolean,
 *   onCheckClose: () => void,
 *   checkSummary: { privateApps?: number, casbApps?: number, hash?: string, peopleAffected?: number | null } | null,
 *   checkUsedOverlay?: boolean,
 *   checkPending?: boolean,
 *   applyOpen: boolean,
 *   onApplyClose: () => void,
 *   applyPending?: boolean,
 *   onApply: () => void,
 *   applyResult?: { status?: string, plan?: { revokes?: unknown[], grants?: unknown[] } } | null,
 * }} props
 */
export function CompileDialogs({
  checkOpen,
  onCheckClose,
  checkSummary,
  checkUsedOverlay,
  checkPending,
  applyOpen,
  onApplyClose,
  applyPending,
  onApply,
  applyResult,
}) {
  const { t } = useTranslation('apps')
  return (
    <>
      <Dialog
        open={checkOpen}
        onClose={onCheckClose}
        title={t('policy.checkTitle')}
        description={checkUsedOverlay ? t('policy.checkOverlayHint') : t('policy.checkSavedHint')}
        onConfirm={onCheckClose}
        confirmLabel={t('policy.close')}
      >
        {checkPending ? (
          <p className="text-sm text-ink-slate">{t('policy.checkRunning')}</p>
        ) : checkSummary ? (
          <ul className="list-inside list-disc text-sm text-ink-slate">
            <li>{t('policy.wouldPrivate', { count: checkSummary.privateApps ?? 0 })}</li>
            <li>{t('policy.wouldCasb', { count: checkSummary.casbApps ?? 0 })}</li>
            {checkSummary.peopleAffected != null ? (
              <li>{t('policy.peopleAffected', { count: checkSummary.peopleAffected })}</li>
            ) : (
              <li className="opacity-80">{t('policy.peopleAffectedGap')}</li>
            )}
            {checkSummary.hash ? (
              <li className="font-mono text-xs">{t('policy.hash', { hash: checkSummary.hash })}</li>
            ) : null}
          </ul>
        ) : (
          <p className="text-sm text-ink-slate">{t('policy.checkEmpty')}</p>
        )}
      </Dialog>

      <Dialog
        open={applyOpen}
        onClose={onApplyClose}
        title={t('policy.applyTitle')}
        description={t('policy.applyBody')}
        onConfirm={onApply}
        confirmLabel={applyPending ? t('policy.applying') : t('policy.applyConfirm')}
        confirmDisabled={applyPending}
      >
        {applyResult ? (
          <p className="text-sm text-ink-slate">
            {t('policy.applyResult', {
              status: applyResult.status ?? '—',
              revokes: applyResult.plan?.revokes?.length ?? 0,
              grants: applyResult.plan?.grants?.length ?? 0,
            })}
          </p>
        ) : null}
      </Dialog>
    </>
  )
}
