import ActivityPage from '@/features/investigate/activity/ActivityPage.jsx'
import CasesPage from '@/features/investigate/cases/CasesPage.jsx'
import AdminChangesPage from '@/features/investigate/admin-changes/AdminChangesPage.jsx'

/** Dev-only harness for screenshots (guarded route in App.jsx). */
export default function InvestigatePreview() {
  return (
    <div className="flex flex-col gap-12 p-4" data-testid="investigate-preview">
      <section aria-label="Activity">
        <ActivityPage />
      </section>
      <section aria-label="Cases">
        <CasesPage />
      </section>
      <section aria-label="Admin changes">
        <AdminChangesPage />
      </section>
    </div>
  )
}
