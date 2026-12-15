import { useTranslation } from 'react-i18next'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'

/**
 * R6: Microsoft 365 sync is not yet available (matches the public website).
 * No live controls — do not offer actions that would call the mail sync API.
 */
export default function M365Sync() {
  const { t } = useTranslation()
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('mailSettings.m365Title', 'Microsoft 365 mailboxes')}</CardTitle>
        <CardDescription>{t('mailSettings.m365Unavailable', 'Not yet available')}</CardDescription>
      </CardHeader>
      <CardContent>
        <p className="text-muted-foreground text-sm">
          {t(
            'mailSettings.m365Hint',
            'Not yet available — Microsoft 365 sync is not offered on this appliance today.',
          )}
        </p>
      </CardContent>
    </Card>
  )
}
