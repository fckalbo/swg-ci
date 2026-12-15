import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Dialog } from '@/components/ksar/Dialog.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useAuth } from '@/app/AuthContext.jsx'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { AdvancedNotAllowed } from './AdvancedNotAllowed.jsx'
import { AdvancedStandardPage } from './AdvancedStandardPage.jsx'

function PackCard({ packId, title, description, data, onAccept, onClear, acceptPending, clearPending, t, leavesLine, confirmBody }) {
  const enabled = Boolean(data?.enabled)
  const canAccept = Boolean(data?.ff_enabled)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const honesty = data?.honesty || data?.detail || ''

  return (
    <article className="flex flex-col rounded-lg border border-seam bg-panel" data-testid={`pack-${packId}`}>
      <header className="flex items-start justify-between gap-2 border-b border-seam px-4 py-3">
        <div>
          <h2 className="text-sm font-semibold text-ink">{title}</h2>
          <p className="mt-0.5 text-xs text-ink-slate">{description}</p>
        </div>
        <Chip tone={enabled ? 'allow' : 'neutral'}>{enabled ? t('packs.statusOn') : t('packs.statusOff')}</Chip>
      </header>
      {honesty ? <p className="px-4 py-2 text-xs text-ink-slate">{honesty}</p> : null}
      {leavesLine ? <p className="px-4 pb-2 text-xs text-ink-slate">{leavesLine}</p> : null}
      <footer className="mt-auto border-t border-seam px-4 py-3">
        {enabled ? (
          <Button variant="danger-outline" disabled={clearPending} onClick={() => onClear()}>
            {t('packs.turnOff')}
          </Button>
        ) : (
          <Button variant="primary" disabled={acceptPending || !canAccept} onClick={() => setConfirmOpen(true)}>
            {canAccept ? t('packs.accept') : t('packs.ffDisabled')}
          </Button>
        )}
      </footer>
      <Dialog
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title={t('packs.acceptConfirmTitle')}
        description={confirmBody || t('packs.acceptConfirmBody')}
        confirmLabel={t('packs.accept')}
        confirmText={t('packs.acceptWord')}
        onConfirm={() => {
          onAccept()
          setConfirmOpen(false)
        }}
      />
    </article>
  )
}

export default function OptionalPacksPage() {
  const { t } = useTranslation('advanced')
  const { isAdmin } = useAuth()
  const toast = useToast()
  const qc = useQueryClient()

  const urlvetQ = useQuery({
    queryKey: ['admin', 'urlvet-pack'],
    queryFn: async () => (await api.get('/api/v1/security/urlvet-pack')).data,
    enabled: isAdmin,
  })
  const mailQ = useQuery({
    queryKey: ['admin', 'mail-pack'],
    queryFn: async () => (await api.get('/api/v1/security/mail-pack')).data,
    enabled: isAdmin,
  })

  const acceptUrlvet = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/urlvet-pack/accept', { confirm: true })).data,
    onSuccess: () => {
      toast(t('packs.accepted'))
      void qc.invalidateQueries({ queryKey: ['admin', 'urlvet-pack'] })
    },
  })
  const clearUrlvet = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/urlvet-pack/clear', {})).data,
    onSuccess: () => {
      toast(t('packs.cleared'))
      void qc.invalidateQueries({ queryKey: ['admin', 'urlvet-pack'] })
    },
  })
  const acceptMail = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/mail-pack/accept', { confirm: true })).data,
    onSuccess: () => {
      toast(t('packs.accepted'))
      void qc.invalidateQueries({ queryKey: ['admin', 'mail-pack'] })
    },
  })
  const clearMail = useMutation({
    mutationFn: async () => (await api.post('/api/v1/security/mail-pack/clear', {})).data,
    onSuccess: () => {
      toast(t('packs.cleared'))
      void qc.invalidateQueries({ queryKey: ['admin', 'mail-pack'] })
    },
  })

  if (!isAdmin) {
    return (
      <AdvancedNotAllowed
        roleLabelKey="notAllowed.roleAdmin"
        titleKey="notAllowed.adminTitle"
        bodyKey="notAllowed.adminBody"
        pageTitleKey="packs.title"
        pageSubtitleKey="packs.subtitle"
        honesty="packs.honesty"
      />
    )
  }

  const pending = urlvetQ.isPending || mailQ.isPending
  const error = urlvetQ.error || mailQ.error
  const urlvetUrl = String(urlvetQ.data?.urlvet_url || urlvetQ.data?.url || '').trim()
  const urlvetLocal =
    !urlvetUrl ||
    /^(https?:\/\/)?(127\.0\.0\.1|localhost|::1)(:|\/|$)/i.test(urlvetUrl) ||
    Boolean(urlvetQ.data?.urlvet_on_appliance)
  const urlvetLeaves = urlvetLocal
    ? t('packs.urlvetLeavesLocal')
    : t('packs.urlvetLeavesAppliance', { url: urlvetUrl || 'URLVET_PACK_URL' })

  return (
    <AdvancedStandardPage title={t('packs.title')} subtitle={t('packs.subtitle')} honesty={t('packs.honesty')}>
      {pending ? (
        <State kind="skeleton" />
      ) : error ? (
        <State kind="error" title={t('common.loadError')}>
          {formatApiError(error)}
        </State>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <PackCard
            packId="urlvet"
            title={t('packs.urlvetTitle')}
            description={t('packs.urlvetDescription', t('packs.urlvetDesc'))}
            data={urlvetQ.data}
            onAccept={() => acceptUrlvet.mutate()}
            onClear={() => clearUrlvet.mutate()}
            acceptPending={acceptUrlvet.isPending}
            clearPending={clearUrlvet.isPending}
            t={t}
            leavesLine={urlvetLeaves}
            confirmBody={t('packs.acceptConfirmBody')}
          />
          <PackCard
            packId="mail"
            title={t('packs.mailTitle')}
            description={t('packs.mailDesc')}
            data={mailQ.data}
            onAccept={() => acceptMail.mutate()}
            onClear={() => clearMail.mutate()}
            acceptPending={acceptMail.isPending}
            clearPending={clearMail.isPending}
            t={t}
          />
        </div>
      )}
    </AdvancedStandardPage>
  )
}
