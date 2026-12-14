import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useAuth } from '@/app/AuthContext.jsx'
import { Button } from '@/components/ksar/Button.jsx'
import { Chip } from '@/components/ksar/Chip.jsx'
import { Drawer } from '@/components/ksar/Drawer.jsx'
import { GatePassage } from '@/components/ksar/GatePassage.jsx'
import { MonoText } from '@/components/ksar/MonoText.jsx'
import { formatTrafficUser } from '@/shared/lib/trafficSource.js'
import { gateStepsFromTraffic } from '../lib/gateStepsFromTraffic.js'
import { plainTrafficWhy } from '../lib/plainReason.js'
import { plainVerdictLabel } from '../lib/plainVerdictLabel.js'

function hostFromUrl(raw) {
  const s = raw.replace(/^https?:\/\//i, '')
  return s.split('/')[0].split(':')[0]
}

function verdictChipTone(verdict) {
  const v = String(verdict || '').toLowerCase()
  if (v === 'allow') return 'allow'
  if (v === 'rbi') return 'safe'
  if (v.startsWith('block')) return 'block'
  return 'neutral'
}

/** @param {{ row: Record<string, unknown> | null, open: boolean, onClose: () => void }} props */
export function WhyVerdictDrawer({ row, open, onClose }) {
  const { t } = useTranslation('investigate')
  const { canPolicyEdit } = useAuth()
  if (!row) return null

  const verdict = String(row.action || row.verdict || '')
  const host = row.destination || row.url || ''
  const steps = gateStepsFromTraffic(row, t)
  const device = row.source_hostname || row.device_id || ''
  const person = formatTrafficUser(row)
  const hostForRule = String(row.destination || hostFromUrl(String(row.url || '')) || '').trim()

  const drawerTitle = verdict.toLowerCase().startsWith('block')
    ? t('activity.drawer.titleBlocked')
    : verdict.toLowerCase() === 'rbi'
      ? t('activity.drawer.titleSafe')
      : t('activity.drawer.titleAllow')

  return (
    <Drawer
      open={open}
      title={drawerTitle}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('activity.drawer.close')}
          </Button>
          <Link
            to={`/cases?person=${encodeURIComponent(person)}`}
            className="inline-flex min-h-9 items-center justify-center rounded-md border border-transparent bg-petrol-fill px-3.5 py-[9px] text-sm font-medium text-[var(--on-fill)] hover:bg-[var(--petrol-fill-hover)]"
          >
            {t('activity.drawer.seeCasesForPerson')}
          </Link>
        </>
      }
    >
      <div className="flex flex-col gap-5">
        <div className="flex flex-wrap items-center gap-2">
          <Chip tone={verdictChipTone(verdict)}>{plainVerdictLabel(verdict, t)}</Chip>
          {row.timestamp ? (
            <span className="text-sm text-ink-slate">{new Date(String(row.timestamp)).toLocaleString()}</span>
          ) : null}
        </div>
        <MonoText className="text-lg font-semibold">{host}</MonoText>
        <p className="text-sm text-ink-slate">{t('activity.drawer.lead')}</p>
        {/* W2-PF10 (finding 21): one sentence that says what decided this row. */}
        <p className="text-sm font-medium" data-testid="why-sentence">
          {plainTrafficWhy(row, t)}
        </p>
        <div>
          <p className="mb-2 text-sm font-medium">{t('activity.drawer.gatesTitle')}</p>
          <GatePassage label={t('activity.drawer.gatesTitle')} steps={steps} />
        </div>
        <dl className="grid gap-2 text-sm">
          <div>
            <dt className="text-ink-slate">{t('activity.colPersonPc')}</dt>
            <dd className="font-medium">{person}</dd>
          </div>
          {device ? (
            <div>
              <dt className="text-ink-slate">{t('activity.drawer.pc')}</dt>
              <dd>
                <MonoText>
                  {device}
                  {row.client_ip ? ` · ${row.client_ip}` : ''}
                </MonoText>
              </dd>
            </div>
          ) : null}
          <div>
            <dt className="text-ink-slate">{t('activity.drawer.fullUrl')}</dt>
            <dd>
              <MonoText className="break-all">{String(row.url || host)}</MonoText>
            </dd>
          </div>
          <div>
            <dt className="text-ink-slate">{t('activity.drawer.requestId')}</dt>
            <dd>
              <MonoText>{String(row.id || '—')}</MonoText>
            </dd>
          </div>
        </dl>
        <div className="rounded-lg border border-seam bg-panel-sunk p-4">
          <p className="mb-3 text-sm font-medium">{t('activity.drawer.actionsTitle')}</p>
          <div className="flex flex-col gap-2">
            {canPolicyEdit ? (
              <Link
                to={hostForRule ? `/rules?add=${encodeURIComponent(hostForRule)}` : '/rules'}
                className="inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-[9px] text-sm font-medium text-ink hover:bg-panel-sunk"
              >
                {t('activity.drawer.alwaysAllow')}
              </Link>
            ) : (
              <p className="text-xs text-ink-slate">{t('activity.drawer.policyViewOnly')}</p>
            )}
            <Link
              to={`/test-site?url=${encodeURIComponent(String(row.url || `https://${row.destination || ''}`))}`}
              className="inline-flex min-h-9 items-center justify-center rounded-md border border-seam-strong bg-panel px-3.5 py-[9px] text-sm font-medium text-ink hover:bg-panel-sunk"
            >
              {t('activity.drawer.testAgain')}
            </Link>
          </div>
        </div>
      </div>
    </Drawer>
  )
}
