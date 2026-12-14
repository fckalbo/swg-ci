import { Component } from 'react'
import { useTranslation } from 'react-i18next'
import { State } from '@/components/ksar/State.jsx'

/**
 * Error boundary for one page section (F-092). A widget that throws while rendering shows a
 * plain "could not be shown" panel in its own place; the page around it keeps working. The
 * error goes to the browser console for engineers, never on screen (the auditor saw a stack
 * trace from the app-level boundary).
 *
 * Used by Overview, Rules and Computers. It belongs in shared/ui; it lives here because
 * Wave 2 gives this task only these feature folders.
 *
 * @extends {Component<{ label?: string, children: import('react').ReactNode }, { error: unknown }>}
 */
export class SectionBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
    this.reset = this.reset.bind(this)
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error, info) {
    console.error('[admin-ui] section render error', this.props.label || '', error, info?.componentStack)
  }

  reset() {
    this.setState({ error: null })
  }

  render() {
    if (this.state.error) return <SectionFallback label={this.props.label} onRetry={this.reset} />
    return this.props.children
  }
}

/** @param {{ label?: string, onRetry: () => void }} props */
function SectionFallback({ label, onRetry }) {
  const { t } = useTranslation('overview')
  return (
    <div className="rounded-lg border border-seam bg-panel">
      <State
        kind="error"
        title={label ? t('sectionError.titleNamed', { section: label }) : t('sectionError.title')}
        actionLabel={t('sectionError.retry')}
        onAction={onRetry}
      >
        {t('sectionError.body')}
      </State>
    </div>
  )
}
