import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import {
  getHostInterface,
  getNetworkDesired,
  getNetworkInterfaces,
  getNetworkIsolation,
  getNetworkStatus,
  postNetworkApply,
  postNetworkConfirm,
  postNetworkRollback,
  putNetworkDesired,
} from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { computeSubnetMaskFromPrefix } from '@/features/network/lib/networkValidate.js'
import {
  buildDesiredPayload,
  defaultDataForm,
  isolationError,
  mgmtFromInterface,
  trialSecondsRemaining,
} from '@/features/network/lib/networkDesired.js'

function stateBadgeVariant(state) {
  if (state === 'CONFIGURED' || state === 'LOCKED') return 'default'
  if (state === 'PROVISIONING') return 'secondary'
  return 'outline'
}

function NicFields({ prefix, form, onChange, dhcp4 }) {
  const maskHint = form.prefix_length ? computeSubnetMaskFromPrefix(form.prefix_length) : ''
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor={`${prefix}-dhcp`}>IPv4 mode</Label>
        <select
          id={`${prefix}-dhcp`}
          className="border-input bg-background ring-offset-background focus-visible:ring-ring flex h-9 w-full rounded-md border px-3 py-1 text-sm focus-visible:ring-2 focus-visible:outline-none"
          value={dhcp4 ? 'dhcp' : 'static'}
          onChange={(e) => onChange({ dhcp4: e.target.value === 'dhcp' })}
        >
          <option value="static">Static</option>
          <option value="dhcp">DHCP</option>
        </select>
      </div>
      {!dhcp4 ? (
        <>
          <div className="space-y-2">
            <Label htmlFor={`${prefix}-addr`}>IPv4 address</Label>
            <Input
              id={`${prefix}-addr`}
              value={form.address}
              onChange={(e) => onChange({ address: e.target.value })}
              placeholder="10.0.1.50"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor={`${prefix}-prefix`}>Prefix length</Label>
            <Input
              id={`${prefix}-prefix`}
              type="number"
              min={1}
              max={32}
              value={form.prefix_length}
              onChange={(e) => onChange({ prefix_length: e.target.value })}
            />
            {maskHint ? <p className="text-muted-foreground text-xs">Subnet mask: {maskHint}</p> : null}
          </div>
        </>
      ) : null}
    </>
  )
}

/**
 * Phase 3 dual-NIC appliance network wizard (read/write + netplan try countdown).
 */
export default function ApplianceNetworkWizard() {
  const qc = useQueryClient()
  const statusQ = useQuery({
    queryKey: ['admin', 'network', 'status'],
    queryFn: () => getNetworkStatus(),
    refetchInterval: (q) => (q.state.data?.trial_active ? 2000 : false),
  })
  const ifaceQ = useQuery({
    queryKey: ['admin', 'network', 'interface'],
    queryFn: () => getHostInterface(),
  })
  const ifacesQ = useQuery({
    queryKey: ['admin', 'network', 'interfaces'],
    queryFn: () => getNetworkInterfaces(),
  })
  const isolationQ = useQuery({
    queryKey: ['admin', 'network', 'isolation'],
    queryFn: () => getNetworkIsolation(),
    retry: false,
  })
  const desiredQ = useQuery({
    queryKey: ['admin', 'network', 'desired'],
    queryFn: () => getNetworkDesired(),
    retry: false,
  })

  const [mgmt, setMgmt] = useState(() => mgmtFromInterface(null))
  const [data, setData] = useState(() => defaultDataForm())
  const [planeIsolation, setPlaneIsolation] = useState('linked')
  const [dirty, setDirty] = useState(false)
  const [actionNote, setActionNote] = useState(null)
  const [countdown, setCountdown] = useState(null)

  const ifaces = ifacesQ.data ?? []
  const status = statusQ.data
  const trialActive = Boolean(status?.trial_active)

  const serverMgmt = useMemo(
    () => mgmtFromInterface(ifaceQ.data, isolationQ.data),
    [ifaceQ.data, isolationQ.data],
  )

  useEffect(() => {
    if (!ifaceQ.data || dirty) return
    setMgmt(serverMgmt)
  }, [ifaceQ.data, serverMgmt, dirty])

  useEffect(() => {
    if (dirty) return
    const doc = desiredQ.data
    if (doc) {
      if (doc.plane_isolation === 'isolated' || doc.plane_isolation === 'linked') {
        setPlaneIsolation(doc.plane_isolation)
      }
      const nic = doc.data
      if (nic && nic.enabled) {
        const route0 = Array.isArray(nic.routes) && nic.routes[0] ? nic.routes[0] : null
        setData({
          enabled: true,
          interface: nic.interface || '',
          dhcp4: Boolean(nic.dhcp4),
          address: nic.ipv4?.address ?? '',
          prefix_length: nic.ipv4?.prefix_length ?? 24,
          route_to: route0?.to ?? '',
          route_via: route0?.via ?? '',
        })
      }
      return
    }
    const iso = isolationQ.data
    if (!iso) return
    if (iso.mode === 'isolated' || iso.mode === 'linked') {
      setPlaneIsolation(iso.mode)
    }
    if (iso.data_enabled && iso.data_interface) {
      setData((d) => ({ ...d, enabled: true, interface: iso.data_interface || d.interface }))
    }
  }, [desiredQ.data, isolationQ.data, dirty])

  useEffect(() => {
    if (isolationError(mgmt.interface, data, planeIsolation)) {
      setPlaneIsolation('linked')
    }
  }, [mgmt.interface, data, planeIsolation])

  useEffect(() => {
    if (!trialActive || !status) {
      setCountdown(null)
      return
    }
    const tick = () => setCountdown(trialSecondsRemaining(status))
    tick()
    const id = setInterval(tick, 1000)
    return () => clearInterval(id)
  }, [trialActive, status])

  const invalidateNetwork = () => {
    qc.invalidateQueries({ queryKey: ['admin', 'network'] })
    qc.invalidateQueries({ queryKey: ['admin', 'network', 'client-gateway'] })
  }

  /** Save desired netplan document, then start netplan try (single operator action). */
  const applyChangesMut = useMutation({
    mutationFn: async () => {
      const built = buildDesiredPayload(mgmt, data, planeIsolation)
      if (!built.ok) throw new Error(built.error)
      await putNetworkDesired(built.payload)
      return postNetworkApply()
    },
    onSuccess: () => {
      setDirty(false)
      setActionNote({
        tone: 'success',
        text: 'Changes applied — netplan trial started. Confirm connectivity before the countdown expires, then click Confirm.',
      })
      invalidateNetwork()
    },
    onError: (err) => setActionNote({ tone: 'error', text: formatApiError(err) }),
  })

  const confirmMut = useMutation({
    mutationFn: () => postNetworkConfirm(),
    onSuccess: () => {
      setActionNote({ tone: 'success', text: 'Network configuration committed.' })
      invalidateNetwork()
    },
    onError: (err) => setActionNote({ tone: 'error', text: formatApiError(err) }),
  })

  const rollbackMut = useMutation({
    mutationFn: () => postNetworkRollback(),
    onSuccess: () => {
      setActionNote({ tone: 'success', text: 'Trial rolled back to last applied configuration.' })
      invalidateNetwork()
    },
    onError: (err) => setActionNote({ tone: 'error', text: formatApiError(err) }),
  })

  const busy = applyChangesMut.isPending || confirmMut.isPending || rollbackMut.isPending
  const loading = statusQ.isPending || ifaceQ.isPending || ifacesQ.isPending

  const pickSecondNic = (current, exclude) => {
    const other = ifaces.find((i) => i.name !== exclude)
    return other?.name ?? current
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle>VM network</CardTitle>
          {status?.state ? <Badge variant={stateBadgeVariant(status.state)}>{status.state}</Badge> : null}
          {status?.setup_required ? <Badge variant="destructive">Setup required</Badge> : null}
        </div>
        <CardDescription>
          Set management and data interfaces by role (addresses can differ per customer), DHCP or static per NIC, host
          DNS, and Isolated vs Linked. Click <strong>Apply changes</strong> to write netplan and start a trial — confirm
          before automatic rollback.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {loading ? <Skeleton className="h-40 w-full" /> : null}

        {statusQ.isError ? (
          <Alert variant="destructive">
            <AlertTitle>Could not load network status</AlertTitle>
            <AlertDescription>{formatApiError(statusQ.error)}</AlertDescription>
          </Alert>
        ) : null}

        {status && !status.agent_reachable ? (
          <Alert variant="destructive">
            <AlertTitle>Host agent unreachable</AlertTitle>
            <AlertDescription>
              Confirm <code className="text-xs">swg-host-agent</code> is running and the sidecar can access{' '}
              <code className="text-xs">/run/ai-swg/host-agent.sock</code>.
            </AlertDescription>
          </Alert>
        ) : null}

        {status?.setup_required && status.state !== 'PROVISIONING' ? (
          <Alert>
            <AlertTitle>Proxy traffic blocked</AlertTitle>
            <AlertDescription>
              Classify and DLP paths return <code className="text-xs">SETUP_REQUIRED</code> until network state reaches
              CONFIGURED.
            </AlertDescription>
          </Alert>
        ) : null}

        {actionNote ? (
          <Alert variant={actionNote.tone === 'error' ? 'destructive' : 'default'}>
            <AlertDescription>{actionNote.text}</AlertDescription>
          </Alert>
        ) : null}

        {trialActive ? (
          <div
            className="border-primary bg-primary/5 fixed inset-x-0 top-0 z-50 border-b px-4 py-3 shadow-md"
            role="status"
            aria-live="polite"
          >
            <div className="mx-auto flex max-w-2xl flex-wrap items-center justify-between gap-3">
              <div>
                <p className="font-medium">Netplan trial active</p>
                <p className="text-muted-foreground text-sm">
                  {countdown != null
                    ? `Automatic rollback in ${countdown}s if not confirmed.`
                    : 'Confirm connectivity, then commit or roll back.'}
                </p>
              </div>
              <div className="flex gap-2">
                <Button size="sm" disabled={busy} onClick={() => confirmMut.mutate()}>
                  Confirm
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => rollbackMut.mutate()}>
                  Roll back
                </Button>
              </div>
            </div>
          </div>
        ) : null}

        {!loading && status?.agent_reachable ? (
          <>
            <section className="space-y-4">
              <h3 className="text-sm font-medium">IP 1 — Management interface</h3>
              <p className="text-muted-foreground text-xs">
                Primary VM address (admin UI, SSH, sidecar). Choose DHCP or static, then set address and gateway if static.
              </p>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2 sm:col-span-2">
                  <Label htmlFor="mgmt-if">Interface</Label>
                  <select
                    id="mgmt-if"
                    className="border-input bg-background ring-offset-background focus-visible:ring-ring flex h-9 w-full rounded-md border px-3 py-1 text-sm focus-visible:ring-2 focus-visible:outline-none"
                    value={mgmt.interface}
                    onChange={(e) => {
                      setDirty(true)
                      setMgmt((m) => ({ ...m, interface: e.target.value }))
                    }}
                  >
                    <option value="">Select NIC…</option>
                    {ifaces.map((i) => (
                      <option key={i.name} value={i.name}>
                        {i.name}
                        {i.operstate ? ` (${i.operstate})` : ''}
                      </option>
                    ))}
                  </select>
                </div>
                <NicFields
                  prefix="mgmt"
                  form={mgmt}
                  dhcp4={mgmt.dhcp4}
                  onChange={(patch) => {
                    setDirty(true)
                    setMgmt((m) => ({ ...m, ...patch }))
                  }}
                />
                {!mgmt.dhcp4 ? (
                  <div className="space-y-2">
                    <Label htmlFor="mgmt-gw">Default gateway</Label>
                    <Input
                      id="mgmt-gw"
                      value={mgmt.gateway}
                      onChange={(e) => {
                        setDirty(true)
                        setMgmt((m) => ({ ...m, gateway: e.target.value }))
                      }}
                      placeholder="10.0.1.1"
                    />
                  </div>
                ) : null}
                <div className="space-y-2 sm:col-span-2">
                  <Label htmlFor="mgmt-dns">VM DNS servers (comma-separated)</Label>
                  <Input
                    id="mgmt-dns"
                    value={mgmt.dns}
                    onChange={(e) => {
                      setDirty(true)
                      setMgmt((m) => ({ ...m, dns: e.target.value }))
                    }}
                    placeholder="192.168.1.1, 8.8.8.8"
                  />
                  <p className="text-muted-foreground text-xs">
                    Written to netplan on the host OS. For proxy upstream resolvers (Envoy), use Settings → Network → DNS.
                  </p>
                </div>
              </div>
            </section>

            <section className="space-y-4 border-t pt-4">
              <div className="flex items-center gap-2">
                <input
                  id="data-enabled"
                  type="checkbox"
                  className="size-4 rounded border"
                  checked={data.enabled}
                  onChange={(e) => {
                    setDirty(true)
                    const enabled = e.target.checked
                    setData((d) => ({
                      ...d,
                      enabled,
                      interface: enabled ? pickSecondNic(d.interface, mgmt.interface) : d.interface,
                    }))
                    if (!enabled) setPlaneIsolation('linked')
                  }}
                />
                <Label htmlFor="data-enabled">Enable IP 2 — data interface (dual-NIC)</Label>
              </div>

              {data.enabled ? (
                <div className="grid gap-4 sm:grid-cols-2">
                  <p className="text-muted-foreground text-xs sm:col-span-2">
                    Second NIC for client proxy traffic. DHCP or static independent of management.
                  </p>
                  <div className="space-y-2 sm:col-span-2">
                    <Label htmlFor="data-if">Data interface</Label>
                    <select
                      id="data-if"
                      className="border-input bg-background ring-offset-background focus-visible:ring-ring flex h-9 w-full rounded-md border px-3 py-1 text-sm focus-visible:ring-2 focus-visible:outline-none"
                      value={data.interface}
                      onChange={(e) => {
                        setDirty(true)
                        setData((d) => ({ ...d, interface: e.target.value }))
                      }}
                    >
                      <option value="">Select NIC…</option>
                      {ifaces
                        .filter((i) => i.name !== mgmt.interface)
                        .map((i) => (
                          <option key={i.name} value={i.name}>
                            {i.name}
                            {i.operstate ? ` (${i.operstate})` : ''}
                          </option>
                        ))}
                    </select>
                  </div>
                  <NicFields
                    prefix="data"
                    form={data}
                    dhcp4={data.dhcp4}
                    onChange={(patch) => {
                      setDirty(true)
                      setData((d) => ({ ...d, ...patch }))
                    }}
                  />
                  <div className="space-y-2">
                    <Label htmlFor="data-route-to">Static route destination (CIDR)</Label>
                    <Input
                      id="data-route-to"
                      value={data.route_to}
                      onChange={(e) => {
                        setDirty(true)
                        setData((d) => ({ ...d, route_to: e.target.value }))
                      }}
                      placeholder="10.10.0.0/16"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="data-route-via">Route via (gateway)</Label>
                    <Input
                      id="data-route-via"
                      value={data.route_via}
                      onChange={(e) => {
                        setDirty(true)
                        setData((d) => ({ ...d, route_via: e.target.value }))
                      }}
                      placeholder={mgmt.gateway || '10.0.1.1'}
                    />
                  </div>
                </div>
              ) : null}
            </section>

            <section className="space-y-3 border-t pt-4">
              <h3 className="text-sm font-medium">Plane isolation</h3>
              <p className="text-muted-foreground text-xs">
                Isolated blocks routing between the two selected interfaces and stops the proxy from fetching management
                addresses. Linked is today&apos;s behaviour. Isolated needs two different NICs — this lab stays Linked
                until then.
              </p>
              {isolationError(mgmt.interface, data, 'isolated') ? (
                <Alert>
                  <AlertTitle>Isolated unavailable</AlertTitle>
                  <AlertDescription>{isolationError(mgmt.interface, data, 'isolated')}</AlertDescription>
                </Alert>
              ) : null}
              <div className="flex flex-col gap-2 sm:flex-row">
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="radio"
                    name="plane-isolation"
                    className="size-4"
                    checked={planeIsolation === 'linked'}
                    onChange={() => {
                      setDirty(true)
                      setPlaneIsolation('linked')
                    }}
                  />
                  Linked
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="radio"
                    name="plane-isolation"
                    className="size-4"
                    disabled={Boolean(isolationError(mgmt.interface, data, 'isolated'))}
                    checked={planeIsolation === 'isolated'}
                    onChange={() => {
                      setDirty(true)
                      setPlaneIsolation('isolated')
                    }}
                  />
                  Isolated
                </label>
              </div>
              <p className="text-muted-foreground text-xs">
                Management: <code className="text-xs">{mgmt.interface || '—'}</code>
                {mgmt.address ? (
                  <>
                    {' '}
                    <code className="text-xs">{mgmt.address}</code>
                  </>
                ) : null}
                {data.enabled ? (
                  <>
                    {' '}
                    · Data: <code className="text-xs">{data.interface || '—'}</code>
                    {data.address ? (
                      <>
                        {' '}
                        <code className="text-xs">{data.address}</code>
                      </>
                    ) : null}
                  </>
                ) : isolationQ.data?.data_address ? (
                  <>
                    {' '}
                    · Data plane (same NIC, linked):{' '}
                    <code className="text-xs">{isolationQ.data.data_address}</code>
                  </>
                ) : null}
              </p>
            </section>

            <div className="flex flex-wrap gap-2 border-t pt-4">
              <Button
                disabled={busy || trialActive}
                onClick={() => applyChangesMut.mutate()}
              >
                {applyChangesMut.isPending ? 'Applying…' : 'Apply changes'}
              </Button>
              {trialActive ? (
                <>
                  <Button size="sm" disabled={busy} onClick={() => confirmMut.mutate()}>
                    Confirm
                  </Button>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => rollbackMut.mutate()}>
                    Roll back
                  </Button>
                </>
              ) : null}
            </div>
          </>
        ) : null}
      </CardContent>
    </Card>
  )
}
