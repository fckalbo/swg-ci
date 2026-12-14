import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { FileQuestionIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'

/** Catch-all for unknown console routes (C-001). */
export default function NotFoundPage() {
  const { t } = useTranslation()
  return (
    <div className="mx-auto flex max-w-lg flex-col items-center gap-4 py-16 text-center">
      <FileQuestionIcon className="text-muted-foreground size-12 stroke-[1.25]" aria-hidden />
      <h1 className="font-heading text-2xl font-semibold tracking-tight">{t('notFound.title')}</h1>
      <p className="text-muted-foreground text-sm">{t('notFound.description')}</p>
      <Button type="button" asChild variant="default">
        <Link to="/">{t('notFound.backToDashboard')}</Link>
      </Button>
    </div>
  )
}
