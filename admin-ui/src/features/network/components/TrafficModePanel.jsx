import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

/**
 * Phase 1 traffic reception mode (read-only hardcoded copy — not desired-state).
 * Kept unmounted from NetworkWorkspace until this panel writes real config.
 */
export default function TrafficModePanel() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Traffic reception mode</CardTitle>
        <CardDescription>
          How client browsers reach the SWG gateway. Transparent interception (TProxy) is planned for Phase 3.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="traffic-mode">Current mode</Label>
          <Input id="traffic-mode" readOnly value="Explicit proxy (PAC / manual proxy settings)" />
        </div>
        <Alert>
          <AlertTitle>Pilot default</AlertTitle>
          <AlertDescription>
            Users point browsers at the client gateway host and port configured below. HAProxy publishes{' '}
            <code className="text-xs">0.0.0.0:80</code> on the appliance host — no re-bind is required when the host IP
            changes.
          </AlertDescription>
        </Alert>
      </CardContent>
    </Card>
  )
}
