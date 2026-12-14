import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Table, TableCell, TableFrame, TableHead, TableRow, TableSkeleton } from '@/components/ksar/Table.jsx'
import { UnsavedChangesGuard } from '@/components/ksar/UnsavedChangesGuard.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import CustomRulesSection from './CustomRulesSection.jsx'
import { classifyDlpPreview, getDlpPolicy, putDlpPolicy } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useToast } from '@/components/ksar/ToastProvider.jsx'

const POLICY_KEY = ['admin', 'dlp-policy']
const SENSITIVITY_CLASSES = ['Public', 'Internal', 'Confidential', 'Restricted']
const CHANNELS = ['web', 'email', 'endpoint']
const SELECTABLE_ACTIONS = ['allow', 'log', 'justify']

function emptyMatrix() {
  /** @type {Record<string, Record<string, string>>} */
  const matrix = {}
  for (const cls of SENSITIVITY_CLASSES) {
    matrix[cls] = { web: 'log', email: 'log', endpoint: 'log' }
  }
  return matrix
}

/** @param {unknown} raw */
function normalizeMatrix(raw) {
  const matrix = emptyMatrix()
  if (!raw || typeof raw !== 'object') return matrix
  for (const cls of SENSITIVITY_CLASSES) {
    const row = /** @type {Record<string, unknown>} */ (raw)[cls]
    if (!row || typeof row !== 'object') continue
    for (const ch of CHANNELS) {
      const action = String(/** @type {Record<string, unknown>} */ (row)[ch] || '')
      if (['allow', 'log', 'justify', 'block', 'encrypt'].includes(action)) {
        matrix[cls][ch] = action
      }
    }
  }
  return matrix
}

/** @param {Record<string, Record<string, string>>} matrix */
function matrixForSave(matrix) {
  /** @type {Record<string, Record<string, string>>} */
  const out = {}
  for (const cls of SENSITIVITY_CLASSES) {
    out[cls] = {}
    for (const ch of CHANNELS) {
      const value = matrix[cls]?.[ch] || 'log'
      out[cls][ch] = value === 'block' ? 'log' : value
    }
  }
  return out
}

/** @param {Record<string, Record<string, string>>} matrix */
function matrixHasStoredBlock(matrix) {
  return SENSITIVITY_CLASSES.some((cls) => CHANNELS.some((ch) => matrix[cls]?.[ch] === 'block'))
}

/**
 * @param {{
 *   value: string,
 *   cls: string,
 *   ch: string,
 *   canPolicyEdit: boolean,
 *   onChange: (action: string) => void,
 *   t: (key: string) => string,
 * }} props
 */
function PolicyActionCell({ value, canPolicyEdit, onChange, t }) {
  if (value === 'encrypt') {
    return <span className="text-sm text-ink-slate">{t('actionEncrypt')}</span>
  }
  if (value === 'block') {
    return (
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-ink">{t('actionBlockSaved')}</span>
        {canPolicyEdit ? (
          <Button variant="ghost" className="h-7 px-2 text-xs" type="button" onClick={() => onChange('log')}>
            {t('actionUseLogOnly')}
          </Button>
        ) : null}
      </div>
    )
  }
  return (
    <select
      className="w-full rounded-md border border-seam bg-panel px-2 py-1.5 text-sm"
      disabled={!canPolicyEdit}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      {SELECTABLE_ACTIONS.map((action) => (
        <option key={action} value={action}>
          {actionLabel(action, t)}
        </option>
      ))}
      <option disabled value="block">
        {t('actionBlockUnavailable')}
      </option>
    </select>
  )
}

/** @param {string} action @param {(key: string) => string} t */
function actionLabel(action, t) {
  const map = {
    allow: 'actionAllow',
    log: 'actionLog',
    justify: 'actionJustify',
  }
  return t(map[action] || action)
}

/** @param {string} cls @param {(k: string) => string} t */
function sensitivityLabel(cls, t) {
  const key = `class${cls.replace(/\s+/g, '')}`
  return t(key, { defaultValue: cls })
}

function channelLabel(ch, t) {
  if (ch === 'web') return t('channelWeb')
  if (ch === 'email') return t('channelEmail')
  return t('channelEndpoint')
}

export default function RulesTab() {
  const { t } = useTranslation('dataleaks')
  const { canPolicyEdit } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()
  const [matrix, setMatrix] = useState(emptyMatrix)
  const [markers, setMarkers] = useState('')
  const [savedMarkers, setSavedMarkers] = useState('')
  const [savedMatrix, setSavedMatrix] = useState(emptyMatrix)
  const [snippet, setSnippet] = useState('')
  const [preview, setPreview] = useState(null)

  const policyQ = useQuery({ queryKey: POLICY_KEY, queryFn: getDlpPolicy, staleTime: 30_000 })

  useEffect(() => {
    const policy = policyQ.data
    if (!policy) return
    const next = normalizeMatrix(policy.matrix)
    setMatrix(next)
    setSavedMatrix(next)
    const m = Array.isArray(policy.company_markers) ? policy.company_markers.join('\n') : ''
    setMarkers(m)
    setSavedMarkers(m)
  }, [policyQ.data])

  const dirty = useMemo(
    () => JSON.stringify(matrix) !== JSON.stringify(savedMatrix) || markers !== savedMarkers,
    [matrix, savedMatrix, markers, savedMarkers],
  )

  const storedBlock = useMemo(
    () => matrixHasStoredBlock(matrix) || matrixHasStoredBlock(savedMatrix),
    [matrix, savedMatrix],
  )

  const saveMut = useMutation({
    mutationFn: () =>
      putDlpPolicy({
        matrix: matrixForSave(matrix),
        company_markers: markers
          .split(/[\n,]/)
          .map((item) => item.trim())
          .filter(Boolean),
        endpoint: policyQ.data?.endpoint,
      }),
    onSuccess: () => {
      const sanitized = matrixForSave(matrix)
      setMatrix(sanitized)
      setSavedMatrix(sanitized)
      setSavedMarkers(markers)
      toast(t('rulesSaved'))
      void qc.invalidateQueries({ queryKey: POLICY_KEY })
    },
    onError: (err) => toast(formatApiError(err)),
  })

  const previewMut = useMutation({
    mutationFn: () => classifyDlpPreview({ text: snippet }),
    onSuccess: (data) => setPreview(data),
    onError: (err) => toast(formatApiError(err)),
  })

  if (policyQ.isPending) {
    return <TableSkeleton columns={4} label={t('rulesTitle')} />
  }

  if (policyQ.isError) {
    return (
      <State kind="error" title={t('rulesLoadError')} onAction={() => policyQ.refetch()}>
        {formatApiError(policyQ.error)}
      </State>
    )
  }

  return (
    <div className="flex flex-col gap-4 lg:flex-row">
      <UnsavedChangesGuard when={dirty} />
      <div className="min-w-0 flex-1 space-y-4">
        {dirty ? (
          <Notice tone="warning" title={t('rulesUnsaved')}>
            {t('rulesHint')}
          </Notice>
        ) : (
          <Notice tone="info" title={t('rulesTitle')}>
            {t('rulesHint')}
          </Notice>
        )}
        {!canPolicyEdit ? (
          <Notice tone="warning" title={t('rulesReadOnly')}>
            {t('rulesHint')}
          </Notice>
        ) : null}
        {storedBlock ? (
          <Notice tone="warning" title={t('actionBlockSaved')}>
            {t('rulesBlockStoredFootnote')}
          </Notice>
        ) : null}
        <Table>
          <TableFrame label={t('rulesTitle')}>
            <TableHead>
              <tr>
                <TableCell header>{t('colSensitivity')}</TableCell>
                {CHANNELS.map((ch) => (
                  <TableCell key={ch} header>
                    {channelLabel(ch, t)}
                  </TableCell>
                ))}
              </tr>
            </TableHead>
            <tbody>
              {SENSITIVITY_CLASSES.map((cls) => (
                <TableRow key={cls}>
                  <TableCell className="font-medium">{sensitivityLabel(cls, t)}</TableCell>
                  {CHANNELS.map((ch) => (
                    <TableCell key={ch}>
                      <PolicyActionCell
                        value={matrix[cls]?.[ch] || 'log'}
                        cls={cls}
                        ch={ch}
                        canPolicyEdit={canPolicyEdit}
                        t={t}
                        onChange={(next) =>
                          setMatrix((prev) => ({
                            ...prev,
                            [cls]: { ...(prev[cls] || {}), [ch]: next },
                          }))
                        }
                      />
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </tbody>
          </TableFrame>
        </Table>
        <label className="flex flex-col gap-1">
          <span className="text-sm font-medium text-ink">{t('rulesMarkers')}</span>
          <span className="text-xs text-ink-slate">{t('rulesMarkersHint')}</span>
          <textarea
            rows={4}
            disabled={!canPolicyEdit}
            className="rounded-lg border border-seam bg-panel px-2.5 py-2 font-mono text-sm"
            value={markers}
            onChange={(e) => setMarkers(e.target.value)}
          />
        </label>
        {canPolicyEdit ? (
          <Button data-testid="dlp-policy-save" disabled={!dirty || saveMut.isPending} onClick={() => saveMut.mutate()}>
            {saveMut.isPending ? t('common.saving') : t('rulesSave')}
          </Button>
        ) : null}
        <CustomRulesSection />
      </div>
      <aside className="w-full shrink-0 space-y-3 lg:w-72">
        <h3 className="text-sm font-semibold text-ink">{t('rulesTryTitle')}</h3>
        <p className="text-xs text-ink-slate">{t('rulesTryHint')}</p>
        <textarea
          className="min-h-28 w-full rounded-lg border border-seam bg-panel px-2.5 py-2 text-sm"
          placeholder={t('rulesTryPlaceholder')}
          value={snippet}
          onChange={(e) => setSnippet(e.target.value)}
        />
        <Button
          variant="secondary"
          disabled={!snippet.trim() || previewMut.isPending}
          onClick={() => previewMut.mutate()}
        >
          {t('rulesTryButton')}
        </Button>
        {preview ? (
          <p className="text-xs text-ink-slate">
            {t('rulesTryResult', {
              class: preview.sensitivity_class || '—',
              action: preview.action || preview.risk_action || '—',
            })}
          </p>
        ) : null}
      </aside>
    </div>
  )
}
