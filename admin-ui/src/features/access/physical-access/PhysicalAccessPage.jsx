import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/ksar/Chip.jsx'
import { PageHead } from '@/components/ksar/PageHead.jsx'

/** Exact EN product copy (also in apps.json physicalAccess.body for all locales). */
export const PHYSICAL_ACCESS_BODY_EN =
  'Coming soon: decide who may enter which area by connecting your door-access system. Not available yet — nothing on this page controls a door today.'

/**
 * Coming-soon Physical access (founder goal 2026-12-11).
 * No form, no setting, no API, no stored data.
 */
export default function PhysicalAccessPage() {
  const { t } = useTranslation('apps')
  return (
    <div className="flex flex-col gap-5" data-testid="physical-access-coming-soon">
      <PageHead
        title={t('physicalAccess.title')}
        subtitle={
          <span className="inline-flex items-center gap-2">
            <Chip tone="neutral">{t('physicalAccess.badge')}</Chip>
          </span>
        }
      />
      <p className="max-w-2xl text-sm text-ink-slate">{t('physicalAccess.body', PHYSICAL_ACCESS_BODY_EN)}</p>
    </div>
  )
}
