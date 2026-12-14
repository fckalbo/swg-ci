import { Navigate, useLocation } from 'react-router-dom'
import { peopleRedirectTarget } from './redirects.js'

/** Redirect legacy People URLs to canonical Ksar routes. */
export default function LegacyPeopleRedirect() {
  const { pathname, search } = useLocation()
  const target = peopleRedirectTarget(pathname, search)
  if (!target) return null
  return <Navigate to={target} replace />
}
