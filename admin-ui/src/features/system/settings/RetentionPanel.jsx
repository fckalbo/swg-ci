import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ksar/Button.jsx'
import { Notice } from '@/components/ksar/Notice.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/** W4-H: show and set retention days for existing stores only. */
export default function RetentionPanel() {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const [draft, setDraft] = useState({})

  const q = useQuery({
    queryKey: ['admin', 'settings', 'retention'],
    queryFn: async () => (await api.get('/admin/settings/retention')).data,
    retry: false,
  })

  const saveMut = useMutation({
    mutationFn: async (body) => (await api.put('/admin/settings/retention', body)).data,
    onSuccess: (data) => {
      qc.setQueryData(['admin', 'settings', 'retention'], data)
      setDraft({})
      toast?.success?.(t('settingsRetention.saved', { defaultValue: 'Retention updated' }))
    },
    onError: (err) => {
      toast?.error?.(formatApiError(err) || t('settingsRetention.saveFailed', { defaultValue: 'Could not save' }))
    },
  })

  if (q.isPending) return <State kind="skeleton" />
  if (q.isError) {
    return (
      <Notice tone="warning" title={t('settingsRetention.loadError', { defaultValue: 'Could not load retention' })}>
        {formatApiError(q.error)}
      </Notice>
    )
  }

  const stores = q.data?.stores || []
  const honesty = q.data?.honesty || ''

  function onSave() {
    const body = {}
    for (const [k, v] of Object.entries(draft)) {
      const n = Number(v)
      if (Number.isFinite(n) && n >= 1) body[k] = n
    }
    if (!Object.keys(body).length) return
    saveMut.mutate(body)
  }

  return (
    <div className="flex flex-col gap-4">
      {honesty ? (
        <Notice tone="info" title={t('settingsRetention.honestyTitle', { defaultValue: 'About deletion' })}>
          {honesty}
        </Notice>
      ) : null}
      <ul className="divide-y divide-seam rounded-lg border border-seam bg-panel">
        {stores.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div>
              <p className="font-medium text-ink">{s.label || s.id}</p>
              <p className="text-sm text-ink-slate">
                {s.configured
                  ? t('settingsRetention.settingLine', {
                      setting: s.setting,
                      defaultValue: `Setting: ${s.setting}`,
                    })
                  : t('settingsRetention.notConfigured', { defaultValue: 'not configured' })}
              </p>
            </div>
            {s.configured ? (
              <label className="flex items-center gap-2 text-sm text-ink">
                <span>{t('settingsRetention.days', { defaultValue: 'Days' })}</span>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  className="w-24 rounded border border-seam bg-background px-2 py-1"
                  value={draft[s.id] ?? s.days ?? ''}
                  onChange={(e) => setDraft((d) => ({ ...d, [s.id]: e.target.value }))}
                />
              </label>
            ) : (
              <span className="text-sm text-ink-slate">{s.status}</span>
            )}
          </li>
        ))}
      </ul>
      <div>
        <Button type="button" disabled={saveMut.isPending || !Object.keys(draft).length} onClick={onSave}>
          {t('settingsRetention.save', { defaultValue: 'Save retention' })}
        </Button>
      </div>
    </div>
  )
}
