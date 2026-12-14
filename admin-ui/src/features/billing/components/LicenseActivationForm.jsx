import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2Icon } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { activateLicense } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import { useAuth } from '@/app/AuthContext.jsx'

/**
 * Extract human-readable message from license activation errors.
 * @param {unknown} err
 */
function licenseErrorMessage(err) {
  const d = err?.response?.data?.detail
  if (typeof d === 'object' && d !== null) {
    const msg = d.message || d.code
    if (String(msg).toLowerCase().includes('signature')) {
      return 'Invalid Signature — the license token could not be verified. Check the vendor public key and paste the full SWG-LIC-v2 string.'
    }
    return String(msg || JSON.stringify(d))
  }
  const text = formatApiError(err)
  if (text.toLowerCase().includes('signature')) {
    return 'Invalid Signature — the license token could not be verified.'
  }
  return text
}

/**
 * @param {{ onSuccess?: () => void }} props
 */
export function LicenseActivationForm({ onSuccess }) {
  const { isSuperadmin } = useAuth()
  const qc = useQueryClient()
  const [token, setToken] = useState('')
  const [errorMsg, setErrorMsg] = useState('')

  const activateMut = useMutation({
    mutationFn: () => activateLicense(token.trim()),
    onSuccess: () => {
      setErrorMsg('')
      setToken('')
      qc.invalidateQueries({ queryKey: ['admin', 'license', 'status'] })
      onSuccess?.()
    },
    onError: (err) => {
      setErrorMsg(licenseErrorMessage(err))
    },
  })

  if (!isSuperadmin) {
    return (
      <p className="text-muted-foreground text-sm">
        License activation requires superadmin privileges. Contact your platform administrator.
      </p>
    )
  }

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="license-token">Enterprise license token</Label>
        <textarea
          id="license-token"
          rows={6}
          value={token}
          onChange={(e) => {
            setToken(e.target.value)
            if (errorMsg) setErrorMsg('')
          }}
          placeholder="SWG-LIC-v2.eyJ...payload...signature"
          className="border-input bg-background ring-offset-background placeholder:text-muted-foreground focus-visible:ring-ring flex min-h-[140px] w-full rounded-md border px-3 py-2 font-mono text-xs focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50"
          disabled={activateMut.isPending}
        />
        <p className="text-muted-foreground text-xs">
          Paste the full vendor-signed <span className="font-mono">SWG-LIC-v2</span> string issued for this deployment.
        </p>
      </div>

      {errorMsg ? (
        <Alert variant="destructive" className="border-destructive/50">
          <AlertTitle>Activation failed</AlertTitle>
          <AlertDescription>{errorMsg}</AlertDescription>
        </Alert>
      ) : null}

      <Button
        type="button"
        disabled={activateMut.isPending || token.trim().length < 32}
        onClick={() => activateMut.mutate()}
      >
        {activateMut.isPending ? (
          <>
            <Loader2Icon className="mr-2 size-4 animate-spin" />
            Verifying signature…
          </>
        ) : (
          'Activate license'
        )}
      </Button>
    </div>
  )
}
