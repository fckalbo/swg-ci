import { Component } from 'react'
import i18n from '@/i18n/index.js'

/**
 * Catches render errors in child trees and shows a reload prompt instead of a blank screen.
 * @param {{ children: import('react').ReactNode }} props
 */
export class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error }
  }

  componentDidCatch(error, errorInfo) {
    console.error('[admin-ui] render error', error, errorInfo)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="bg-background text-foreground flex min-h-full flex-col items-center justify-center gap-4 p-8 text-center">
          <h1 className="font-heading text-2xl font-semibold tracking-tight text-foreground">{i18n.t('errorCard.title')}</h1>
          <p className="text-muted-foreground max-w-md text-sm">{i18n.t('errorCard.reloadHint')}</p>
          <button
            type="button"
            className="bg-primary text-primary-foreground hover:bg-primary/90 rounded-md px-4 py-2 text-sm font-medium"
            onClick={() => window.location.reload()}
          >
            {i18n.t('errorCard.reload')}
          </button>
        </div>
      )
    }
    return this.props.children
  }
}
