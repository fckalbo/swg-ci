import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { apiErrorHonesty, formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Shared Alert for Security pages — soft tone for not_configured / ff_off honesty objects.
 * @param {{ error: unknown, title?: string }} props
 */
export default function HonestyErrorAlert({ error, title = 'Error' }) {
  if (!error) return null
  const h = apiErrorHonesty(error)
  return (
    <Alert variant={h?.tone === 'warn' ? 'default' : 'destructive'}>
      <AlertTitle>{h?.code || title}</AlertTitle>
      <AlertDescription>{formatApiError(error)}</AlertDescription>
    </Alert>
  )
}
