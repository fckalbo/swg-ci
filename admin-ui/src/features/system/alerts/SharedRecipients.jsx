import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { deleteSharedRecipient, getSharedRecipients, saveSharedRecipient } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Team mailboxes (founder pack doc 21 §2 "Who gets it"): e.g. it-alerts@customer.com, set by a
 * superadmin. They get the default schedule (System immediate, Security immediate, others daily /
 * weekly). Admins can see the list; only superadmins change it.
 */
export default function SharedRecipients() {
  const { t } = useTranslation()
  const { isSuperadmin, isAdmin } = useAuth()
  const qc = useQueryClient()
  const [email, setEmail] = useState('')
  const [lang, setLang] = useState('en')
  const q = useQuery({ queryKey: ['notification-shared'], queryFn: getSharedRecipients, enabled: isAdmin })
  const add = useMutation({
    mutationFn: () => saveSharedRecipient({ email, lang }),
    onSuccess: () => {
      setEmail('')
      qc.invalidateQueries({ queryKey: ['notification-shared'] })
    },
  })
  const remove = useMutation({
    mutationFn: deleteSharedRecipient,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notification-shared'] }),
  })
  if (!isAdmin) return null
  const items = q.data?.items ?? []

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('notifPrefs.sharedTitle', 'Team mailboxes')}</CardTitle>
        <CardDescription>
          {t(
            'notifPrefs.sharedHint',
            'Shared addresses such as it-alerts@company.com. They get System and Security problems immediately and a daily / weekly summary of the rest.',
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {items.length ? (
          <ul className="divide-y rounded border">
            {items.map((r) => (
              <li key={r.id} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                <span>
                  {r.email} <span className="text-muted-foreground text-xs">({r.lang === 'fr' ? 'Français' : 'English'})</span>
                </span>
                {isSuperadmin ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    aria-label={t('notifPrefs.sharedRemove', 'Remove')}
                    disabled={remove.isPending}
                    onClick={() => remove.mutate(r.id)}
                  >
                    <Trash2Icon className="size-4" />
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground text-sm">{t('notifPrefs.sharedEmpty', 'No team mailbox yet.')}</p>
        )}
        {isSuperadmin ? (
          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-xs"
              type="email"
              value={email}
              placeholder="it-alerts@company.com"
              aria-label={t('notifPrefs.sharedEmail', 'Team mailbox address')}
              onChange={(e) => setEmail(e.target.value)}
            />
            <select
              className="border-input bg-background h-9 rounded-md border px-2 text-sm"
              value={lang}
              aria-label={t('notifPrefs.lang', 'Email language')}
              onChange={(e) => setLang(e.target.value)}
            >
              <option value="en">English</option>
              <option value="fr">Français</option>
            </select>
            <Button type="button" variant="outline" disabled={!email || add.isPending} onClick={() => add.mutate()}>
              {t('notifPrefs.sharedAdd', 'Add')}
            </Button>
          </div>
        ) : (
          <p className="text-muted-foreground text-xs">{t('notifPrefs.sharedSuperOnly', 'Only a super admin can add or remove team mailboxes.')}</p>
        )}
        {add.error ? <p className="text-destructive text-sm">{formatApiError(add.error)}</p> : null}
        {remove.error ? <p className="text-destructive text-sm">{formatApiError(remove.error)}</p> : null}
      </CardContent>
    </Card>
  )
}
