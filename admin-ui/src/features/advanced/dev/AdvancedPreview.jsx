import HonestyGatesPage from '../HonestyGatesPage.jsx'

/** DEV-only harness for screenshots (light / dark / ar) — no mock API in production. */
export default function AdvancedPreview() {
  return (
    <div className="p-6">
      <HonestyGatesPage />
    </div>
  )
}
