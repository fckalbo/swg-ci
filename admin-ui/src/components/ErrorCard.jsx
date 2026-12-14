import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'

export function ErrorCard({ title, message, onRetry }) {
  const { t } = useTranslation()
  const resolvedTitle = title ?? t('errorCard.title')
  return (
    <Card className="border-destructive/50 bg-destructive/5">
      <CardContent className="pt-6">
        <p className="text-destructive font-medium">{resolvedTitle}</p>
        {message ? <p className="text-muted-foreground mt-1 text-sm">{message}</p> : null}
        {onRetry ? (
          <Button type="button" variant="outline" size="sm" className="mt-4" onClick={onRetry}>
            {t('common.retry')}
          </Button>
        ) : null}
      </CardContent>
    </Card>
  )
}
