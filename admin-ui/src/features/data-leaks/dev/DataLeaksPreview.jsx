import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import DataLeaksPage from '../DataLeaksPage.jsx'

const mockClient = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})

const sampleEvents = {
  items: [
    {
      id: 'evt-1',
      timestamp: new Date().toISOString(),
      user_id: 'Karima A.',
      device_id: 'PC-FIN-011',
      filename_meta: 'payroll-oct.xlsx',
      dest_host: 'docs.deepl.com',
      channel: 'web',
      sensitivity_class: 'Restricted',
      triggered_rule: 'PCI_PAN_LUHN',
      masked_samples: ['MA64 0110 •••• 0193'],
      scan_path: 'tap_stream',
      risk_action: 'alert',
      case: { case_status: 'open' },
    },
  ],
}

mockClient.setQueryData(['admin', 'license', 'status'], {
  status: 'ACTIVE',
  enabled_features: ['dlp_scanning'],
})
mockClient.setQueryData(['admin', 'dlp-events', 'violations'], sampleEvents)
mockClient.setQueryData(['admin', 'dlp-fingerprints'], { items: [{ name: 'Payroll template', sensitivity_class: 'Confidential' }] })
mockClient.setQueryData(['admin', 'dlp-exceptions'], { items: [] })
mockClient.setQueryData(['admin', 'dlp-policy'], {
  matrix: { Restricted: { web: 'alert', email: 'log', endpoint: 'justify' } },
  company_markers: ['CONFIDENTIAL'],
})

/** Dev-only harness for screenshots (DEV route). */
export default function DataLeaksPreview() {
  const { t } = useTranslation('dataleaks')
  return (
    <QueryClientProvider client={mockClient}>
      <div className="p-4" data-testid="data-leaks-preview">
        <p className="mb-4 text-sm text-ink-slate">{t('dev.previewNote')}</p>
        <DataLeaksPage />
      </div>
    </QueryClientProvider>
  )
}
