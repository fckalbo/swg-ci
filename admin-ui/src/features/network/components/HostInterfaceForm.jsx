import { useQuery } from '@tanstack/react-query'
import { getHostInterface } from '@/shared/lib/adminApi.js'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { computeSubnetMaskFromPrefix } from '@/features/network/lib/networkValidate.js'

/**
 * Phase 1 read-only host NIC snapshot from the privileged host agent.
 */
export default function HostInterfaceForm() {
  const ifaceQ = useQuery({
    queryKey: ['admin', 'network', 'interface'],
    queryFn: () => getHostInterface(),
  })

  const ipv4 = ifaceQ.data?.ipv4
  const maskHint = ipv4?.prefix_length ? computeSubnetMaskFromPrefix(ipv4.prefix_length) : ''

  return (
    <Card>
      <CardHeader>
        <CardTitle>Appliance network interface</CardTitle>
        <CardDescription>
          Read-only host NIC status via the privileged host agent (Phase 1). Configuration apply arrives in Phase 2.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {ifaceQ.isPending ? <Skeleton className="h-32 w-full" /> : null}
        {ifaceQ.isError ? (
          <Alert variant="destructive">
            <AlertTitle>Could not load host interface</AlertTitle>
            <AlertDescription>{formatApiError(ifaceQ.error)}</AlertDescription>
          </Alert>
        ) : null}
        {ifaceQ.data && !ifaceQ.data.agent_reachable ? (
          <Alert variant="destructive">
            <AlertTitle>Host agent unreachable</AlertTitle>
            <AlertDescription>
              Confirm <code className="text-xs">swg-host-agent</code> is running and the sidecar can access its Unix
              socket.
            </AlertDescription>
          </Alert>
        ) : null}
        {ifaceQ.data?.agent_reachable ? (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="iface-name">Interface</Label>
                <Input id="iface-name" readOnly value={ifaceQ.data.interface || '—'} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="iface-dhcp">IPv4 mode</Label>
                <Input id="iface-dhcp" readOnly value={ifaceQ.data.dhcp4 ? 'DHCP' : 'Static'} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="iface-ipv4">IPv4 address</Label>
                <Input id="iface-ipv4" readOnly value={ipv4?.address ?? '—'} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="iface-prefix">Prefix length</Label>
                <Input id="iface-prefix" readOnly value={ipv4?.prefix_length ?? '—'} />
                {maskHint ? (
                  <p className="text-muted-foreground text-xs">Subnet mask: {maskHint}</p>
                ) : null}
              </div>
              <div className="space-y-2 sm:col-span-2">
                <Label htmlFor="iface-gw">Default gateway</Label>
                <Input id="iface-gw" readOnly value={ipv4?.gateway ?? '—'} />
              </div>
            </div>
            {ifaceQ.data.ipv6 ? (
              <Alert>
                <AlertTitle>IPv6 configured</AlertTitle>
                <AlertDescription>
                  {ifaceQ.data.ipv6.address}/{ifaceQ.data.ipv6.prefix_length}
                  {ifaceQ.data.ipv6.gateway ? ` · gateway ${ifaceQ.data.ipv6.gateway}` : ''}
                </AlertDescription>
              </Alert>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  )
}
