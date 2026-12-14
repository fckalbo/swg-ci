import { Navigate } from 'react-router-dom'

export default function WhitelistToolsPage() {
  return <Navigate to="/policies?view=bulk" replace />
}
