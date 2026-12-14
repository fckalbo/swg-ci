import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { addSniBypass, getSniBypassList, removeSniBypass } from '@/shared/lib/adminApi.js'
import { ConfirmActionDialog } from '@/components/ConfirmActionDialog.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Manage domains exempted from SNI TLS inspection.
 * @param {{ embedded?: boolean }} props When true, omits page-level heading (Policies tab).
 */
export default function SniBypassFeature({ embedded = false }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [domain, setDomain] = useState('')
  const [pendingRemove, setPendingRemove] = useState(null)

  const listQ = useQuery({
    queryKey: ['admin', 'network', 'sni-bypass'],
    queryFn: () => getSniBypassList(),
  })

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['admin', 'network', 'sni-bypass'] })
  }

  const addMut = useMutation({
    mutationFn: (d) => addSniBypass(d),
    onSuccess: () => {
      invalidate()
      setDomain('')
    },
  })
  const removeMut = useMutation({
    mutationFn: (d) => removeSniBypass(d),
    onSuccess: () => {
      setPendingRemove(null)
      invalidate()
    },
  })

  const domains = listQ.data?.domains ?? []
  const busy = addMut.isPending || removeMut.isPending
  const mutErr = addMut.error || removeMut.error

  return (
    <div className={embedded ? 'space-y-6' : 'space-y-8'}>
      {!embedded ? (
        <header>
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">{t('sniBypass.title')}</h1>
          <p className="text-muted-foreground mt-1 text-sm">{t('sniBypass.subtitle')}</p>
        </header>
      ) : null}

      {/* Honesty: the listener renderer ignores this list today (all TLS goes through inspection). */}
      <Alert data-honesty="sni-bypass-not-applied">
        <AlertTitle>{t('sniBypass.notAppliedTitle', 'Not applied today')}</AlertTitle>
        <AlertDescription>
          {t('sniBypass.notAppliedBody', 'Every HTTPS site currently goes through inspection; domains listed here are kept but not exempted. To let a site through without inspection, use the Allow list or a verdict override.')}
        </AlertDescription>
      </Alert>

      {mutErr ? (
        <Alert variant="destructive">
          <AlertTitle>{t('sniBypass.requestFailed')}</AlertTitle>
          <AlertDescription>{formatApiError(mutErr)}</AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('sniBypass.addTitle')}</CardTitle>
          <CardDescription>{t('sniBypass.addDescription')}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1 space-y-2">
            <Label htmlFor="sni-domain">{t('sniBypass.domainLabel')}</Label>
            <Input
              id="sni-domain"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="example.internal"
              autoComplete="off"
            />
          </div>
          <Button
            type="button"
            disabled={busy || !domain.trim()}
            onClick={() => addMut.mutate(domain.trim())}
          >
            {t('sniBypass.addButton')}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('sniBypass.listTitle')}</CardTitle>
          <CardDescription>{t('sniBypass.listDescription', { count: listQ.data?.total ?? domains.length })}</CardDescription>
        </CardHeader>
        <CardContent>
          {listQ.isPending ? (
            <Skeleton className="h-24 w-full" />
          ) : listQ.isError ? (
            <Alert variant="destructive">
              <AlertTitle>{t('sniBypass.loadError')}</AlertTitle>
              <AlertDescription>{formatApiError(listQ.error)}</AlertDescription>
            </Alert>
          ) : domains.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('sniBypass.empty')}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('sniBypass.domainLabel')}</TableHead>
                  <TableHead className="text-right">{t('protect:access.colActions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {domains.map((d) => (
                  <TableRow key={d}>
                    <TableCell className="font-mono text-sm">{d}</TableCell>
                    <TableCell className="text-right">
                      <Button type="button" size="sm" variant="destructive" disabled={busy} onClick={() => setPendingRemove(d)}>
                        {t('common.delete')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ConfirmActionDialog
        open={Boolean(pendingRemove)}
        onOpenChange={(open) => {
          if (!open) setPendingRemove(null)
        }}
        title={t('sniBypass.confirmRemoveTitle')}
        description={t('sniBypass.confirmRemoveDescription', { domain: pendingRemove ?? '' })}
        isPending={removeMut.isPending}
        confirmLabel={t('common.delete')}
        onConfirm={() => pendingRemove && removeMut.mutate(pendingRemove)}
      />
    </div>
  )
}
