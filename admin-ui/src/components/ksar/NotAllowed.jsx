import { useTranslation } from 'react-i18next'
import { State } from './State.jsx'

/**
 * The signed-in person does not have the role this page needs.
 * @param {{ role?: string, children?: import('react').ReactNode }} props
 */
export function NotAllowed({ role, children }) {
  const { t } = useTranslation()
  return (
    <State kind="locked" title={t('ksar.notAllowedTitle')}>
      {children || t('ksar.notAllowedDetail', { role: role || t('shell.roleAdmin') })}
    </State>
  )
}
