import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { State } from '@/components/ksar/State.jsx'
import { useEdition } from '@/app/EditionContext.jsx'

/** Shown on a direct link to a page whose module this edition does not have. */
export default function NotInEditionPage() {
  const { t } = useTranslation()
  const { data } = useEdition()
  const name = data?.name || t('edition.thisEdition')
  return (
    <div className="flex flex-col gap-4 py-6" data-testid="not-in-edition">
      <State kind="empty" title={t('edition.notIncludedTitle')}>
        <span className="block">{t('edition.notIncludedDetail', { name })}</span>
        <Link to="/about-edition" className="mt-3 inline-block font-medium text-petrol hover:underline">
          {t('edition.aboutLink')}
        </Link>
      </State>
    </div>
  )
}
