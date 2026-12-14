import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'

/**
 * Show recovery codes once: copy + download, require "I saved them" before continue.
 * Codes live only in component props/state — never written to storage by this component.
 * @param {{
 *   codes: string[],
 *   onContinue: () => void,
 *   title?: string,
 * }} props
 */
export function RecoveryCodesOnce({ codes, onContinue, title }) {
  const { t } = useTranslation('people')
  const [saved, setSaved] = useState(false)
  const [copied, setCopied] = useState(false)
  const list = Array.isArray(codes) ? codes.filter(Boolean) : []

  async function copyAll() {
    const text = list.join('\n')
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  function download() {
    const blob = new Blob([list.join('\n')], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'amastan-recovery-codes.txt'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="flex flex-col gap-4" data-testid="recovery-codes-once">
      <Notice tone="warning" title={title || t('signIn.recoveryCodesTitle')}>
        {t('signIn.recoveryCodesOnceBody')}
      </Notice>
      <ol className="grid grid-cols-1 gap-1 text-sm sm:grid-cols-2" dir="ltr">
        {list.map((c) => (
          <li key={c} className="rounded border border-seam bg-panel-sunk px-2 py-1 font-mono" dir="ltr">
            {c}
          </li>
        ))}
      </ol>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" onClick={() => void copyAll()}>
          {copied ? t('signIn.copied') : t('signIn.copyCodes')}
        </Button>
        <Button type="button" variant="secondary" onClick={download}>
          {t('signIn.downloadCodes')}
        </Button>
      </div>
      <label className="flex cursor-pointer items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1"
          checked={saved}
          onChange={(e) => setSaved(e.target.checked)}
          data-testid="recovery-codes-saved"
        />
        <span>{t('signIn.recoveryCodesSaved')}</span>
      </label>
      <Button type="button" disabled={!saved} onClick={onContinue}>
        {t('signIn.continueAfterRecovery')}
      </Button>
    </div>
  )
}
