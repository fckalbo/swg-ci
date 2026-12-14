import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'

/** F06 — honest licence gate. */
export default function DataLeaksNotLicensed() {
  const { t } = useTranslation('dataleaks')
  return (
    <StandardPage
      title={t('title')}
      subtitle={t('subtitle')}
      actions={<Chip tone="neutral">{t('detectOnlyBadge')}</Chip>}
    >
      <State kind="locked" title={t('notLicensedTitle')} data-testid="dlp-f06-not-licensed">
        {`${t('notLicensedBody')} ${t('notLicensedNext')}`}
      </State>
    </StandardPage>
  )
}
