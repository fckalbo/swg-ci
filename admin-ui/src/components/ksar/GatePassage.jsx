import { Fragment } from 'react'
import { Gate } from './Gate.jsx'

/**
 * Four arches: Your lists → Categories → AI check → Verdict.
 * @param {{ label?: string, steps: { variant?: string, label?: string, note?: string }[] }} props
 */
export function GatePassage({ label, steps }) {
  return (
    <div role="group" aria-label={label} className="flex items-start">
      {steps.map((step, index) => (
        <Fragment key={`${step.label || 'step'}-${index}`}>
          {index > 0 ? <span className="mt-[26px] h-0.5 min-w-4 flex-1 bg-seam-strong" aria-hidden /> : null}
          <Gate variant={step.variant} label={step.label} note={step.note} />
        </Fragment>
      ))}
    </div>
  )
}
