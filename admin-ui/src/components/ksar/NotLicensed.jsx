import { useTranslation } from 'react-i18next'
import { State } from './State.jsx'

/**
 * The licence does not include this page. The rest of the console keeps working.
 * @param {{ children?: import('react').ReactNode }} props
 */
export function NotLicensed({ children }) {
  const { t } = useTranslation()
  return (
    <State kind="locked" title={t('ksar.notLicensedTitle')}>
      {children || t('ksar.lockedDetail')}
    </State>
  )
}
