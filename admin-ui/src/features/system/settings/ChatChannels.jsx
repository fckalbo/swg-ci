import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  addChatChannel,
  getChatChannels,
  previewChatChannel,
  removeChatChannel,
  setChatChannelNames,
  testChatChannel,
} from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import {
  channelStatus,
  chatReasonPhrase,
  isHttpsWebhookLink,
  isPlainHttpLink,
  labelHost,
  linkHost,
  refusalCode,
} from './chatChannelText.js'

const QK = ['mail-chat']

/** A reason code as its fixed phrase (never the server's English text, which may name a host). */
function useReason() {
  const { t, i18n } = useTranslation()
  return (code) => chatReasonPhrase(t, i18n, code)
}

/** An API error as a phrase: the fixed refusal phrase when the server refused, else its message. */
function useErrorText() {
  const reason = useReason()
  return (err) => {
    const code = refusalCode(err)
    return code ? reason(code) : formatApiError(err)
  }
}

/**
 * The warning and the exact posts (design §3.5) before anything is saved: what leaves the network and
 * to where. The samples are the server's own render of the sent body (chat.render).
 */
function PreviewBlock({ type, includeNames, service, warning, onReady }) {
  const { t } = useTranslation()
  const q = useQuery({
    queryKey: ['mail-chat-preview', type, includeNames],
    queryFn: () => previewChatChannel(type, includeNames),
    staleTime: 0,
    gcTime: 0,
  })
  const ready = q.isSuccess
  useEffect(() => {
    onReady(ready)
  }, [ready, onReady])
  return (
    <div className="space-y-2">
      <div data-leaves-network role="status" className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-950">
        {warning}
      </div>
      {!includeNames ? <p className="text-muted-foreground text-xs">{t('mailSettings.chatNamesDefault')}</p> : null}
      <p className="text-sm font-medium">{t('mailSettings.chatPreviewTitle')}</p>
      <p className="text-muted-foreground text-xs">{t('mailSettings.chatPreviewHelp', { service })}</p>
      {q.isPending ? <Skeleton className="h-16 w-full" /> : null}
      {q.isError ? (
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-destructive text-sm">{formatApiError(q.error)}</p>
          <Button type="button" variant="outline" size="sm" onClick={() => q.refetch()}>
            {t('mailSettings.chatRetry')}
          </Button>
        </div>
      ) : null}
      {q.isSuccess ? (
        <ul className="space-y-2">
          {(q.data?.samples || []).map((s, i) => (
            <li key={i} data-chat-sample className="rounded border px-3 py-2 text-xs">
              <p className="text-muted-foreground">{t(`mailSettings.chatSeverity.${s.notify_type}`, { defaultValue: s.notify_type })}</p>
              <p className="font-medium">{s.title}</p>
              <p className="whitespace-pre-wrap">{s.body}</p>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}

/** Add one HTTPS webhook channel: the link, then the warning and the preview, then Save. */
function AddChannel({ onAdded }) {
  const { t } = useTranslation()
  const reason = useReason()
  const errorText = useErrorText()
  const [url, setUrl] = useState('')
  const [step, setStep] = useState('enter')
  const [localError, setLocalError] = useState('')
  const [previewReady, setPreviewReady] = useState(false)
  const add = useMutation({
    mutationFn: () => addChatChannel({ type: 'webhook', url: url.trim() }),
    onSuccess: () => {
      setUrl('')
      setStep('enter')
      onAdded()
    },
  })
  const saved = add.isSuccess && step === 'enter' && !url

  function next() {
    add.reset()
    const link = url.trim()
    if (isPlainHttpLink(link)) return setLocalError(reason('plain_http'))
    if (!isHttpsWebhookLink(link)) return setLocalError(reason('scheme_not_allowed'))
    setLocalError('')
    setPreviewReady(false)
    setStep('confirm')
  }

  const service = linkHost(url) || t('mailSettings.chatServiceUnknown')

  return (
    <div data-chat-add className="space-y-2 rounded-md border p-3">
      <p className="text-sm font-medium">{t('mailSettings.chatAddTitle')}</p>
      <div className="space-y-1.5">
        <Label htmlFor="chat-add-url">{t('mailSettings.chatUrl', 'Channel address')}</Label>
        <Input
          id="chat-add-url"
          className="max-w-md font-mono text-xs"
          value={url}
          autoComplete="off"
          spellCheck={false}
          disabled={step === 'confirm'}
          placeholder="jsons://chat.example.com/hooks/alerts"
          onChange={(e) => {
            setUrl(e.target.value)
            setLocalError('')
            if (add.isSuccess) add.reset()
          }}
        />
        <p className="text-muted-foreground text-xs">{t('mailSettings.chatUrlHelp')}</p>
      </div>
      {step === 'enter' ? (
        <Button type="button" variant="outline" disabled={!url.trim()} onClick={next}>
          {t('mailSettings.chatNext')}
        </Button>
      ) : (
        <>
          <PreviewBlock
            type="webhook"
            includeNames={false}
            service={service}
            warning={t('mailSettings.chatLeavesNetwork', { service })}
            onReady={setPreviewReady}
          />
          <div className="flex flex-wrap gap-2">
            <Button type="button" disabled={!previewReady || add.isPending} onClick={() => add.mutate()}>
              {t('mailSettings.chatSave')}
            </Button>
            <Button type="button" variant="outline" disabled={add.isPending} onClick={() => setStep('enter')}>
              {t('mailSettings.chatBack')}
            </Button>
          </div>
        </>
      )}
      {saved ? <p className="text-sm text-emerald-700">{t('mailSettings.chatSaved')}</p> : null}
      {localError ? <p data-chat-add-error className="text-destructive text-sm">{localError}</p> : null}
      {add.error ? <p data-chat-add-error className="text-destructive text-sm">{errorText(add.error)}</p> : null}
    </div>
  )
}

/** One channel: label, status with its meaning and what to do, names, then Test / Edit / Remove. */
function ChannelRow({ channel, canChange, onChanged }) {
  const { t, i18n } = useTranslation()
  const reason = useReason()
  const errorText = useErrorText()
  const [editing, setEditing] = useState(false)
  const [names, setNames] = useState(channel.include_names === true)
  const [confirmRemove, setConfirmRemove] = useState(false)
  const [previewReady, setPreviewReady] = useState(false)
  const status = channelStatus(channel)
  const namesNow = channel.include_names === true
  const when = (iso) => (iso ? new Date(iso).toLocaleString(i18n.language) : '')

  const test = useMutation({ mutationFn: () => testChatChannel(channel.index), onSettled: onChanged })
  const privacy = useMutation({
    mutationFn: () => setChatChannelNames(channel.index, names),
    onSuccess: () => {
      setEditing(false)
      onChanged()
    },
  })
  const remove = useMutation({ mutationFn: () => removeChatChannel(channel.index), onSuccess: onChanged })

  const service = labelHost(channel) || t('mailSettings.chatServiceUnknown')
  const typeLabel = channel.type === 'webhook' ? t('mailSettings.chatTypeWebhook') : t('mailSettings.chatTypeOther')

  return (
    <li data-chat-channel={channel.index} data-chat-status={status} className="space-y-2 px-3 py-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <p className="font-mono text-xs break-all">{channel.label}</p>
          <p className="text-muted-foreground text-xs">{typeLabel}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {status !== 'refused' ? (
            <Button type="button" variant="outline" size="sm" disabled={test.isPending} onClick={() => test.mutate()}>
              {test.isPending ? t('mailSettings.sending', 'Sending…') : t('mailSettings.chatTest', 'Send test message')}
            </Button>
          ) : null}
          {canChange && status !== 'refused' && !editing ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setNames(namesNow)
                setPreviewReady(false)
                setEditing(true)
              }}
            >
              {t('mailSettings.chatEdit')}
            </Button>
          ) : null}
          {canChange && !confirmRemove ? (
            <Button type="button" variant="ghost" size="sm" onClick={() => setConfirmRemove(true)}>
              {t('mailSettings.chatRemove')}
            </Button>
          ) : null}
        </div>
      </div>

      <div className="space-y-0.5 text-sm">
        {status === 'refused' ? (
          <>
            <p className="flex flex-wrap items-center gap-2">
              <Badge variant="destructive">{t('mailSettings.chatStatusRefused')}</Badge>
              <span>{reason(channel.refused_reason)}</span>
            </p>
            <p className="text-muted-foreground text-xs">{t('mailSettings.chatRefusedDo')}</p>
          </>
        ) : status === 'sent' ? (
          <p className="text-emerald-700">{t('mailSettings.chatLastSent', { time: when(channel.last_sent_at) })}</p>
        ) : status === 'not-sent' ? (
          <>
            <p className="text-destructive">
              {t('mailSettings.chatLastNotSent', { time: when(channel.last_attempt_at) })} {reason(channel.last_error)}
            </p>
            <p className="text-muted-foreground text-xs">{t('mailSettings.chatNotSentDo')}</p>
          </>
        ) : (
          <>
            <p>{t('mailSettings.chatNotTested')}</p>
            <p className="text-muted-foreground text-xs">{t('mailSettings.chatNotTestedDo')}</p>
          </>
        )}
        <p className="text-muted-foreground text-xs">{namesNow ? t('mailSettings.chatNamesOn') : t('mailSettings.chatNamesOff')}</p>
      </div>

      {test.data ? (
        <p data-chat-test-result className={test.data.status === 'sent' ? 'text-sm text-emerald-700' : 'text-destructive text-sm'}>
          {test.data.status === 'sent' ? t('mailSettings.chatSent', 'Posted. Check the channel.') : reason(test.data.reason)}
        </p>
      ) : null}
      {test.error ? (
        <p data-chat-test-result className="text-destructive text-sm">
          {errorText(test.error)}
        </p>
      ) : null}

      {confirmRemove ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span>{t('mailSettings.chatRemoveAsk')}</span>
          <Button type="button" variant="destructive" size="sm" disabled={remove.isPending} onClick={() => remove.mutate()}>
            {t('mailSettings.chatRemoveConfirm')}
          </Button>
          <Button type="button" variant="outline" size="sm" disabled={remove.isPending} onClick={() => setConfirmRemove(false)}>
            {t('mailSettings.chatCancel')}
          </Button>
        </div>
      ) : null}
      {remove.error ? <p className="text-destructive text-sm">{errorText(remove.error)}</p> : null}

      {editing ? (
        <div className="space-y-2 rounded-md border p-3">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={names} onChange={(e) => setNames(e.target.checked)} />
            {t('mailSettings.chatNamesLabel')}
          </label>
          {names && !namesNow ? (
            <PreviewBlock
              type={channel.type}
              includeNames
              service={service}
              warning={t('mailSettings.chatNamesWarning', { service })}
              onReady={setPreviewReady}
            />
          ) : null}
          {!names && namesNow ? <p className="text-muted-foreground text-xs">{t('mailSettings.chatNamesOffNote')}</p> : null}
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              disabled={names === namesNow || privacy.isPending || (names && !previewReady)}
              onClick={() => privacy.mutate()}
            >
              {t('mailSettings.chatSave')}
            </Button>
            <Button type="button" variant="outline" size="sm" disabled={privacy.isPending} onClick={() => setEditing(false)}>
              {t('mailSettings.chatCancel')}
            </Button>
          </div>
          {privacy.error ? <p className="text-destructive text-sm">{errorText(privacy.error)}</p> : null}
        </div>
      ) : null}
    </li>
  )
}

/**
 * ME-6 / W9-5: chat channels for System and Security problems, one row per channel (label only: the
 * link holds a secret and is never sent back). W9 texts (B-173): no chat provider is named until it
 * passes Lab G, so the form adds the HTTPS webhook only; the example link is jsons://.
 * Roles: the list and the test are admin (GET /admin/mail/chat, POST /chat/{i}/test); add, edit and
 * remove are superadmin. A role the GET refuses (auditor) gets a sentence, no call and no button.
 */
export default function ChatChannels() {
  const { t } = useTranslation()
  const { isSuperadmin, isAdmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: QK, queryFn: getChatChannels, enabled: Boolean(isAdmin) })
  const changed = () => {
    qc.invalidateQueries({ queryKey: QK })
    qc.invalidateQueries({ queryKey: ['mail-deliveries'] })
  }
  const channels = q.data?.channels ?? []

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('mailSettings.chatTitle', 'Chat channels (webhook)')}</CardTitle>
        <CardDescription>
          {t('mailSettings.chatHint', 'System and Security problems are also posted here, once each. Paste the webhook link your chat tool gives for incoming messages, written in Apprise form. Example of the format only: jsons://chat.example.com/hooks/alerts')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {!isAdmin ? (
          <p className="text-muted-foreground text-sm">{t('mailSettings.chatAdminOnly')}</p>
        ) : q.isPending ? (
          <Skeleton className="h-16 w-full" aria-label={t('mailSettings.chatLoading')} />
        ) : q.isError ? (
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-destructive text-sm">{formatApiError(q.error)}</p>
            <Button type="button" variant="outline" size="sm" onClick={() => q.refetch()}>
              {t('mailSettings.chatRetry')}
            </Button>
          </div>
        ) : (
          <>
            {channels.length ? (
              <ul className="divide-y rounded border">
                {channels.map((c) => (
                  <ChannelRow key={`${c.id}-${c.index}`} channel={c} canChange={isSuperadmin} onChanged={changed} />
                ))}
              </ul>
            ) : (
              <p className="text-muted-foreground text-sm">{t('mailSettings.chatEmpty', 'No chat channel yet.')}</p>
            )}
            {isSuperadmin ? <AddChannel onAdded={changed} /> : <p className="text-muted-foreground text-xs">{t('mailSettings.chatSuperOnly')}</p>}
          </>
        )}
      </CardContent>
    </Card>
  )
}
