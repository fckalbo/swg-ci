import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { grafanaOperatorUrl } from '@/shared/lib/operatorToolLinks.js'
import { OWN_MONITORING_PATH } from './ownMonitoringView.js'
import { useGrafanaOffByChoice } from './useOwnMonitoringConsole.js'

const linkClass = 'text-sm font-medium text-petrol underline'

/**
 * W9-6 (design §8): the sidebar opens this page instead of /grafana/ once Grafana is off by "Use my
 * monitoring" (a stopped Grafana answers 502 behind the Admin UI proxy). It says "off by your choice"
 * only when the console view says so; otherwise it says Grafana is not off and offers the real link.
 */
export default function GrafanaOffPage() {
  const { t } = useTranslation()
  const g = useGrafanaOffByChoice()
  const grafanaBase = typeof import.meta !== 'undefined' && import.meta.env ? import.meta.env.VITE_GRAFANA_BASE_URL : ''
  const grafanaHref = grafanaOperatorUrl({ grafanaBase })
  return (
    <StandardPage title={t('ownMonitoring.grafana.title')} subtitle={t('ownMonitoring.grafana.subtitle')}>
      {g.pending ? (
        <State kind="skeleton" />
      ) : g.off ? (
        <section data-grafana-off="off_by_choice" className="space-y-2 rounded-lg border border-seam bg-panel p-4 text-sm">
          <h2 className="font-heading text-base font-semibold text-ink">{t('ownMonitoring.grafana.offTitle')}</h2>
          <p className="text-ink">{t('ownMonitoring.grafana.offBody')}</p>
          <p className="text-ink-slate">{t('ownMonitoring.grafana.offTodo')}</p>
          <div className="flex flex-wrap gap-4 pt-1">
            <Link className={linkClass} to={OWN_MONITORING_PATH}>
              {t('ownMonitoring.health.open')}
            </Link>
            <Link className={linkClass} to="/health">
              {t('ownMonitoring.openHealth')}
            </Link>
          </div>
        </section>
      ) : (
        <section data-grafana-off="not_off" className="space-y-2 rounded-lg border border-seam bg-panel p-4 text-sm">
          <h2 className="font-heading text-base font-semibold text-ink">{t('ownMonitoring.grafana.notOffTitle')}</h2>
          <p className="text-ink">{t('ownMonitoring.grafana.notOffBody')}</p>
          <div className="flex flex-wrap gap-4 pt-1">
            <a className={linkClass} href={grafanaHref} target="_blank" rel="noopener noreferrer">
              {t('ownMonitoring.grafana.open')}
            </a>
            <Link className={linkClass} to="/health">
              {t('ownMonitoring.openHealth')}
            </Link>
          </div>
        </section>
      )}
    </StandardPage>
  )
}
