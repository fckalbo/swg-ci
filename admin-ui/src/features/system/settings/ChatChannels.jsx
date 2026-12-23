import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { addChatChannel, getChatChannels, removeChatChannel, testChatChannels } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * ME-6: chat channels, each a webhook link in Apprise form. System and Security problems are posted
 * once per occurrence. URLs hold secrets: write-only, shown masked. W9 texts (B-173): no chat
 * provider is named here until it passes Lab G; the example link is HTTPS (jsons://).
 */
export default function ChatChannels() {
  const { t } = useTranslation()
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const [url, setUrl] = useState('')
  const q = useQuery({ queryKey: ['mail-chat'], queryFn: getChatChannels })
  const done = () => qc.invalidateQueries({ queryKey: ['mail-chat'] })
  const add = useMutation({ mutationFn: () => addChatChannel(url), onSuccess: () => { setUrl(''); done() } })
  const remove = useMutation({ mutationFn: removeChatChannel, onSuccess: done })
  const test = useMutation({ mutationFn: testChatChannels, onSettled: () => qc.invalidateQueries({ queryKey: ['mail-deliveries'] }) })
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
        {channels.length ? (
          <ul className="divide-y rounded border">
            {channels.map((c) => (
              <li key={c.index} className="flex items-center justify-between gap-3 px-3 py-2 font-mono text-xs">
                {c.label}
                {isSuperadmin ? (
                  <Button type="button" variant="ghost" size="icon" aria-label={t('notifPrefs.sharedRemove', 'Remove')} disabled={remove.isPending} onClick={() => remove.mutate(c.index)}>
                    <Trash2Icon className="size-4" />
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground text-sm">{t('mailSettings.chatEmpty', 'No chat channel yet.')}</p>
        )}
        <div className="flex flex-wrap gap-2">
          {isSuperadmin ? (
            <>
              <Input className="max-w-md font-mono text-xs" value={url} autoComplete="off" placeholder="jsons://chat.example.com/hooks/alerts" aria-label={t('mailSettings.chatUrl', 'Channel address')} onChange={(e) => setUrl(e.target.value)} />
              <Button type="button" variant="outline" disabled={!url || add.isPending} onClick={() => add.mutate()}>
                {t('notifPrefs.sharedAdd', 'Add')}
              </Button>
            </>
          ) : null}
          {channels.length ? (
            <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
              {test.isPending ? t('mailSettings.sending', 'Sending…') : t('mailSettings.chatTest', 'Send test message')}
            </Button>
          ) : null}
        </div>
        {test.data ? (
          <p className={test.data.status === 'sent' ? 'text-sm text-emerald-600' : 'text-destructive text-sm'}>
            {test.data.status === 'sent' ? t('mailSettings.chatSent', 'Posted. Check the channel.') : t(`mailSettings.reason.${test.data.reason}`, test.data.reason || 'failed')}
          </p>
        ) : null}
        {[add.error, remove.error, test.error].filter(Boolean).map((e, i) => (
          <p key={i} className="text-destructive text-sm">{formatApiError(e)}</p>
        ))}
      </CardContent>
    </Card>
  )
}
