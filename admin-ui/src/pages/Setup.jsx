import { ErrorBoundary } from '@/app/ErrorBoundary.jsx'
import SetupWizardPage from '@/features/setup/SetupWizardPage.jsx'

export default function SetupPage() {
  return (
    <ErrorBoundary>
      <SetupWizardPage />
    </ErrorBoundary>
  )
}
