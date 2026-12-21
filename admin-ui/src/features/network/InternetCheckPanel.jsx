import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  getInternetCheck,
  putInternetCheck,
  resetInternetCheck,
  testInternetCheck,
} from '@/shared/lib/adminApi.js'
import {
  internetCheckErrorWords,
  internetCheckResultWords,
  internetCheckSourceWords,
  parseTargetsText,
} from './lib/internetCheck.js'

const QK = ['admin', 'network', 'internet-check']

/**
 * W6F round 2: the addresses the internet check uses (Health "Internet / upstream"). Superadmin only.
 * A site whose firewall blocks the defaults sets addresses it allows; the console value overrides the
 * environment. Test runs one check now and changes nothing.
 */
export default function InternetCheckPanel() {
  const { t } = useTranslation('system')
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: QK, queryFn: getInternetCheck, enabled: Boolean(isSuperadmin) })
  const [targets, setTargets] = useState('')
  const [dnsName, setDnsName] = useState('')
  const [note, setNote] = useState(null)

  useEffect(() => {
    if (!q.data) return
    setTargets((q.data.tcp_targets || []).join(', '))
    setDnsName(q.data.dns_name || '')
  }, [q.data])

  const typed = () => ({ tcp_targets: parseTargetsText(targets), dns_name: dnsName.trim() })
  const onDone = (text) => (data) => {
    qc.setQueryData(QK, data)
    setNote({ tone: 'ok', title: text, body: '' })
  }
  const onFail = (err) => setNote({ tone: 'bad', title: internetCheckErrorWords(err, t), body: '' })

  const saveMut = useMutation({ mutationFn: () => putInternetCheck(typed()), onSuccess: onDone(t('networkInternetCheck.saved')), onError: onFail })
  const resetMut = useMutation({ mutationFn: () => resetInternetCheck(), onSuccess: onDone(t('networkInternetCheck.resetDone')), onError: onFail })
  const testMut = useMutation({
    mutationFn: () => testInternetCheck(typed()),
    onSuccess: (result) => setNote(internetCheckResultWords(result, t)),
    onError: onFail,
  })
  const busy = saveMut.isPending || resetMut.isPending || testMut.isPending

  if (!isSuperadmin) return null

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('networkInternetCheck.title')}</CardTitle>
        <CardDescription>{t('networkInternetCheck.subtitle')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {q.isPending ? <Skeleton className="h-20 w-full" /> : null}
        {q.isError ? (
          <Alert variant="destructive">
            <AlertTitle>{t('networkInternetCheck.loadError')}</AlertTitle>
            <AlertDescription>{internetCheckErrorWords(q.error, t)}</AlertDescription>
          </Alert>
        ) : null}
        {q.data ? <p className="text-muted-foreground text-sm">{internetCheckSourceWords(q.data.source, t)}</p> : null}
        <div className="space-y-2">
          <Label htmlFor="internet-check-targets">{t('networkInternetCheck.targetsLabel')}</Label>
          <Input
            id="internet-check-targets"
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
            placeholder="9.9.9.9:443, 208.67.222.222:443"
          />
          <p className="text-muted-foreground text-xs">{t('networkInternetCheck.targetsHelp')}</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="internet-check-dns-name">{t('networkInternetCheck.dnsNameLabel')}</Label>
          <Input id="internet-check-dns-name" value={dnsName} onChange={(e) => setDnsName(e.target.value)} placeholder="example.com" />
          <p className="text-muted-foreground text-xs">{t('networkInternetCheck.dnsNameHelp')}</p>
        </div>
        {note ? (
          <Alert variant={note.tone === 'ok' ? 'default' : 'destructive'} role="status">
            <AlertTitle>{note.title}</AlertTitle>
            {note.body ? <AlertDescription>{note.body}</AlertDescription> : null}
          </Alert>
        ) : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="secondary" disabled={busy} onClick={() => testMut.mutate()}>
            {testMut.isPending ? t('networkInternetCheck.testing') : t('networkInternetCheck.test')}
          </Button>
          <Button type="button" disabled={busy} onClick={() => saveMut.mutate()}>
            {saveMut.isPending ? t('networkInternetCheck.saving') : t('networkInternetCheck.save')}
          </Button>
          {q.data?.source === 'console' ? (
            <Button type="button" variant="outline" disabled={busy} onClick={() => resetMut.mutate()}>
              {t('networkInternetCheck.reset')}
            </Button>
          ) : null}
        </div>
      </CardContent>
    </Card>
  )
}
