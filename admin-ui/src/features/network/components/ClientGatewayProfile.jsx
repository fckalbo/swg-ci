import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useToast } from '@/components/ksar/ToastProvider.jsx'
import { getClientGatewayProfile, putClientGatewayProfile } from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { buildClientGatewayPac, buildGpoProxySnippet } from '@/features/network/lib/clientGatewayPac.js'
import { resolveGatewayHostForPac } from '@/features/network/lib/clientGatewayHost.js'
import { isLoopbackOrUnspecifiedHost } from '@/features/setup/lib/enrollServerUrl.js'

/**
 * The gateway host is never pre-filled with loopback (F-087): on a staff PC, 127.0.0.1 is the
 * PC itself. Unknown data address: the field stays empty with a hint. (The bypass list keeps
 * loopback on purpose: PCs must not proxy their own addresses.)
 */
const DEFAULT_FORM = {
  gateway_host: '',
  http_port: 80,
  https_port: 443,
  bypass_list: 'localhost, 127.0.0.1, *.local',
  upstream_parent_proxy_host: '',
  upstream_parent_proxy_port: '',
}

/** The appliance's data address (`suggested_gateway_host`, from SWG_DATA_IP), never loopback. */
function usableSuggestion(data) {
  const suggested = String(data?.suggested_gateway_host ?? '').trim()
  return suggested && !isLoopbackOrUnspecifiedHost(suggested) ? suggested : ''
}

function profileToForm(data) {
  if (!data) return { ...DEFAULT_FORM }
  let gatewayHost = String(data.gateway_host ?? '').trim()
  // A stored placeholder (127.0.0.1 was the default) is replaced by the data address, or left empty.
  if (isLoopbackOrUnspecifiedHost(gatewayHost)) gatewayHost = usableSuggestion(data)
  return {
    gateway_host: gatewayHost,
    http_port: data.http_port ?? DEFAULT_FORM.http_port,
    https_port: data.https_port ?? DEFAULT_FORM.https_port,
    bypass_list: Array.isArray(data.bypass_list) ? data.bypass_list.join(', ') : DEFAULT_FORM.bypass_list,
    upstream_parent_proxy_host: data.upstream_parent_proxy_host || '',
    upstream_parent_proxy_port:
      data.upstream_parent_proxy_port != null ? String(data.upstream_parent_proxy_port) : '',
  }
}

function formToPayload(form) {
  const upstreamHost = form.upstream_parent_proxy_host.trim()
  const upstreamPortRaw = String(form.upstream_parent_proxy_port || '').trim()
  const payload = {
    gateway_host: form.gateway_host.trim(),
    http_port: Number.parseInt(String(form.http_port), 10) || 80,
    https_port: Number.parseInt(String(form.https_port), 10) || 443,
    bypass_list: form.bypass_list
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean),
  }
  if (upstreamHost) {
    payload.upstream_parent_proxy_host = upstreamHost
    payload.upstream_parent_proxy_port = Number.parseInt(upstreamPortRaw, 10) || 8080
  } else {
    payload.upstream_parent_proxy_host = null
    payload.upstream_parent_proxy_port = null
  }
  return payload
}

/**
 * Operator-published client proxy endpoint (Redis) with PAC / GPO export helpers.
 */
/**
 * @param {{ hidePacExport?: boolean }} props
 */
export default function ClientGatewayProfile({ hidePacExport = false }) {
  const { t } = useTranslation()
  const toast = useToast()
  const qc = useQueryClient()
  const profileQ = useQuery({
    queryKey: ['admin', 'network', 'client-gateway'],
    queryFn: () => getClientGatewayProfile(),
  })

  const [form, setForm] = useState(DEFAULT_FORM)
  const [dirty, setDirty] = useState(false)
  const [copyNote, setCopyNote] = useState('')
  const [saveNote, setSaveNote] = useState(null)

  const serverForm = useMemo(() => profileToForm(profileQ.data), [profileQ.data])

  useEffect(() => {
    if (!profileQ.data || dirty) return
    setForm(serverForm)
  }, [profileQ.data, serverForm, dirty])

  const saveMut = useMutation({
    mutationFn: () => putClientGatewayProfile(formToPayload(form)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['admin', 'network', 'client-gateway'] })
      setDirty(false)
      setSaveNote(null)
      toast(t('network.clientGateway.savedToast'))
    },
    onError: (err) => {
      setSaveNote({ ok: false, text: formatApiError(err) })
    },
  })

  const exportProfile = useMemo(() => formToPayload(form), [form])
  const suggestedHost = usableSuggestion(profileQ.data)
  const formHost = form.gateway_host.trim()
  /** '' | 'missing' | 'loopback': Save and the exports stay off until the host is usable. */
  const hostProblem = !formHost ? 'missing' : isLoopbackOrUnspecifiedHost(formHost) ? 'loopback' : ''
  const storedIsPlaceholder = isLoopbackOrUnspecifiedHost(profileQ.data?.gateway_host)
  // Still unsaved: the stored host is the old placeholder and the form shows the data address.
  const prefilledFromData = storedIsPlaceholder && Boolean(suggestedHost) && formHost === suggestedHost
  const showSuggestedHint = Boolean(suggestedHost) && Boolean(hostProblem)

  function applySuggestedHost() {
    if (!suggestedHost) return
    updateField('gateway_host', suggestedHost)
  }

  function updateField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }))
    setDirty(true)
    setSaveNote(null)
  }

  const pacExportProfile = {
    ...exportProfile,
    suggested_gateway_host: profileQ.data?.suggested_gateway_host ?? null,
  }
  const exportHost = resolveGatewayHostForPac(pacExportProfile)
  const exportBlocked = Boolean(hostProblem) || !exportHost

  function downloadPac() {
    const pac = buildClientGatewayPac(pacExportProfile)
    if (!pac) return
    const blob = new Blob([pac], { type: 'application/x-ns-proxy-autoconfig' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'ai-swg-client.pac'
    anchor.click()
    URL.revokeObjectURL(url)
  }

  async function copyGpoSnippet() {
    const snippet = buildGpoProxySnippet(pacExportProfile)
    if (!snippet) return
    try {
      await navigator.clipboard.writeText(snippet)
      setCopyNote(t('network.clientGateway.gpoCopied'))
    } catch {
      setCopyNote(t('network.clientGateway.gpoCopyFailed'))
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('network.clientGateway.title')}</CardTitle>
        <CardDescription>
          {hidePacExport ? t('network.clientGateway.description') : t('network.clientGateway.descriptionPac')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {profileQ.isPending ? <Skeleton className="h-28 w-full" /> : null}
        {profileQ.isError ? (
          <Alert variant="destructive">
            <AlertTitle>{t('network.clientGateway.loadErrorTitle')}</AlertTitle>
            <AlertDescription>{formatApiError(profileQ.error)}</AlertDescription>
          </Alert>
        ) : null}

        {showSuggestedHint ? (
          <Alert>
            <AlertTitle>{t('network.clientGateway.suggestedTitle')}</AlertTitle>
            <AlertDescription className="space-y-2">
              <p>{t('network.clientGateway.suggestedBody', { host: suggestedHost })}</p>
              <Button type="button" size="sm" variant="secondary" onClick={applySuggestedHost}>
                {t('network.clientGateway.applySuggested', { host: suggestedHost })}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {!profileQ.isSuccess ? null : (
        <>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2 sm:col-span-2">
            <Label htmlFor="gw-host">{t('network.clientGateway.gatewayHost')}</Label>
            <Input
              id="gw-host"
              value={form.gateway_host}
              onChange={(e) => updateField('gateway_host', e.target.value)}
              placeholder={t('network.clientGateway.gatewayHostPlaceholder')}
              aria-invalid={hostProblem === 'loopback' || undefined}
              aria-describedby={hostProblem || prefilledFromData ? 'gw-host-hint' : undefined}
            />
            {hostProblem === 'loopback' ? (
              <p id="gw-host-hint" className="text-sm text-destructive">
                {t('computers:gatewayProfile.hostLoopback', { host: formHost })}
              </p>
            ) : null}
            {hostProblem === 'missing' && !suggestedHost ? (
              <Alert id="gw-host-hint">
                <AlertTitle>{t('computers:gatewayProfile.hostUnknownTitle')}</AlertTitle>
                <AlertDescription className="space-y-1">
                  <p>{t('computers:gatewayProfile.hostUnknownBody')}</p>
                  <p className="text-muted-foreground text-xs">{t('computers:gatewayProfile.hostUnknownHelp')}</p>
                </AlertDescription>
              </Alert>
            ) : null}
            {prefilledFromData ? (
              <Alert id="gw-host-hint">
                <AlertTitle>{t('computers:gatewayProfile.prefilledTitle')}</AlertTitle>
                <AlertDescription>{t('computers:gatewayProfile.prefilledBody', { host: formHost })}</AlertDescription>
              </Alert>
            ) : null}
          </div>
          <div className="space-y-2">
            <Label htmlFor="gw-http">{t('network.clientGateway.httpPort')}</Label>
            <Input
              id="gw-http"
              type="number"
              min={1}
              max={65535}
              value={form.http_port}
              onChange={(e) => updateField('http_port', e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="gw-https">{t('network.clientGateway.httpsPort')}</Label>
            <Input
              id="gw-https"
              type="number"
              min={1}
              max={65535}
              value={form.https_port}
              onChange={(e) => updateField('https_port', e.target.value)}
            />
          </div>
          <div className="space-y-2 sm:col-span-2">
            <Label htmlFor="gw-bypass">{t('network.clientGateway.bypassList')}</Label>
            <Input
              id="gw-bypass"
              value={form.bypass_list}
              onChange={(e) => updateField('bypass_list', e.target.value)}
              placeholder="localhost, 127.0.0.1, *.local"
            />
          </div>
        </div>

        <details className="bg-muted/20 rounded-lg border px-4 py-3">
          <summary className="cursor-pointer text-sm font-medium">{t('network.clientGateway.upstreamSummary')}</summary>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="upstream-host">{t('network.clientGateway.upstreamHost')}</Label>
              <Input
                id="upstream-host"
                value={form.upstream_parent_proxy_host}
                onChange={(e) => updateField('upstream_parent_proxy_host', e.target.value)}
                placeholder={t('network.clientGateway.upstreamHostPlaceholder')}
              />
              <p className="text-muted-foreground text-xs">{t('network.clientGateway.upstreamHint')}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="upstream-port">{t('network.clientGateway.upstreamPort')}</Label>
              <Input
                id="upstream-port"
                type="number"
                min={1}
                max={65535}
                value={form.upstream_parent_proxy_port}
                onChange={(e) => updateField('upstream_parent_proxy_port', e.target.value)}
                placeholder="8080"
                disabled={!form.upstream_parent_proxy_host.trim()}
              />
            </div>
          </div>
        </details>

        {profileQ.data?.updated_at ? (
          <p className="text-muted-foreground text-xs">
            {t('network.clientGateway.lastSaved', { when: profileQ.data.updated_at })}
          </p>
        ) : null}

        {saveNote ? (
          <Alert variant={saveNote.ok ? 'default' : 'destructive'}>
            <AlertTitle>
              {saveNote.ok ? t('network.clientGateway.savedToast') : t('computers:gatewayProfile.saveFailed')}
            </AlertTitle>
            <AlertDescription>{saveNote.text}</AlertDescription>
          </Alert>
        ) : null}

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            disabled={saveMut.isPending || profileQ.isPending || !profileQ.isSuccess || Boolean(hostProblem)}
            onClick={() => saveMut.mutate()}
          >
            {saveMut.isPending ? t('network.clientGateway.saving') : t('network.clientGateway.saveProfile')}
          </Button>
          {!hidePacExport ? (
            <Button
              type="button"
              variant="secondary"
              disabled={!profileQ.isSuccess || exportBlocked}
              onClick={downloadPac}
            >
              {t('network.clientGateway.downloadPac')}
            </Button>
          ) : null}
          {!hidePacExport ? (
            <Button
              type="button"
              variant="outline"
              disabled={!profileQ.isSuccess || exportBlocked}
              onClick={() => void copyGpoSnippet()}
            >
              {t('network.clientGateway.copyGpo')}
            </Button>
          ) : null}
        </div>
        {copyNote ? <p className="text-muted-foreground text-xs">{copyNote}</p> : null}
        </>
        )}
      </CardContent>
    </Card>
  )
}
