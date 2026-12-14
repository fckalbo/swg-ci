import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { FlaskConicalIcon, PlusIcon, UploadIcon } from 'lucide-react'
import i18n from '@/i18n/index.js'
import { Button } from './Button.jsx'
import { Chip } from './Chip.jsx'
import { Dialog } from './Dialog.jsx'
import { Drawer } from './Drawer.jsx'
import { Field } from './Field.jsx'
import { FilterChip } from './FilterChip.jsx'
import { FilterField } from './FilterField.jsx'
import { GATE_VARIANTS, Gate } from './Gate.jsx'
import { GatePassage } from './GatePassage.jsx'
import { Notice } from './Notice.jsx'
import { PageHead } from './PageHead.jsx'
import { RadioCard } from './RadioCard.jsx'
import { Segmented } from './Segmented.jsx'
import { State } from './State.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow, TableToolbar } from './Table.jsx'
import { Tabs } from './Tabs.jsx'
import { MonoText } from './MonoText.jsx'
import { NotAllowed } from './NotAllowed.jsx'
import { NotLicensed } from './NotLicensed.jsx'
import { StandardPage } from './StandardPage.jsx'
import { TableSkeleton } from './Table.jsx'
import { Toast } from './Toast.jsx'
import { useToast } from './ToastProvider.jsx'
import { Toggle } from './Toggle.jsx'
import { UnsavedChangesGuard } from './UnsavedChangesGuard.jsx'

const MODES = [
  { value: 'light', labelKey: 'ksar.modeLight' },
  { value: 'dark', labelKey: 'ksar.modeDark' },
  { value: 'ar', labelKey: 'ksar.modeArabic' },
]

/**
 * Dev-only catalogue of the Ksar library in light, dark and Arabic.
 */
export default function KsarGallery() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const mode = params.get('mode') || 'light'
  const [filter, setFilter] = useState('all')
  const [tab, setTab] = useState('rules')
  const [segment, setSegment] = useState('allow')
  const [on, setOn] = useState(true)
  const [radio, setRadio] = useState('allow')
  const [drawer, setDrawer] = useState(false)
  const [dialog, setDialog] = useState(false)
  const [toast, setToast] = useState(false)
  const [selectedRow, setSelectedRow] = useState('pastebin.com')
  const [pageTab, setPageTab] = useState('rules')
  const [dirty, setDirty] = useState(false)
  const showToast = useToast()

  useEffect(() => {
    const previous = i18n.language
    if (mode !== 'ar') return undefined
    void i18n.changeLanguage('ar-SA')
    return () => {
      void i18n.changeLanguage(previous)
    }
  }, [mode])

  const shellClass = mode === 'dark' ? 'ksar-dark' : 'ksar-light'
  const dir = mode === 'ar' ? 'rtl' : 'ltr'
  const lang = mode === 'ar' ? 'ar-SA' : undefined

  const rows = [
    ['login.microsoftonline.com', 'allow', t('ksar.alwaysAllow')],
    ['*.cnss.ma', 'allow', t('ksar.alwaysAllow')],
    ['free-vpn-proxy.net', 'block', t('ksar.alwaysBlock')],
    ['pastebin.com', 'block', t('ksar.alwaysBlock')],
    ['chat.openai.com', 'accent', t('ksar.forced')],
  ]

  return (
    <div className={`${shellClass} min-h-screen bg-ground text-ink`} dir={dir} lang={lang}>
      <div className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-8">
        <PageHead
          title={t('ksar.galleryTitle')}
          subtitle={t('ksar.gallerySubtitle')}
          actions={
            <Segmented
              label={t('ksar.galleryTitle')}
              value={mode}
              onChange={(next) => setParams({ mode: next })}
              options={MODES.map((entry) => ({ value: entry.value, label: t(entry.labelKey) }))}
            />
          }
        />

        <section className="flex flex-col gap-3" aria-labelledby="ksar-actions">
          <h2 id="ksar-actions" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupActions')}</h2>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary"><PlusIcon className="size-4" aria-hidden />{t('ksar.addRule')}</Button>
            <Button variant="secondary"><UploadIcon className="size-4" aria-hidden />{t('ksar.importList')}</Button>
            <Button variant="ghost">{t('ksar.cancel')}</Button>
            <Button variant="danger">{t('ksar.remove')}</Button>
            <Button variant="danger-outline">{t('ksar.deny')}</Button>
          </div>
        </section>

        <section className="flex flex-col gap-3" aria-labelledby="ksar-chips">
          <h2 id="ksar-chips" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupChips')}</h2>
          <div className="flex flex-wrap gap-2">
            <Chip tone="allow">{t('ksar.alwaysAllow')}</Chip>
            <Chip tone="block">{t('ksar.alwaysBlock')}</Chip>
            <Chip tone="safe">{t('ksar.openSafely')}</Chip>
            <Chip tone="neutral">{t('ksar.skipInspection')}</Chip>
            <Chip tone="accent">{t('ksar.forced')}</Chip>
          </div>
          <div className="flex flex-wrap gap-2">
            {[
              ['all', t('ksar.all'), '1,284'],
              ['allow', t('ksar.alwaysAllow'), '1,102'],
              ['block', t('ksar.alwaysBlock'), '168'],
            ].map(([id, label, count]) => (
              <FilterChip key={id} selected={filter === id} count={count} onClick={() => setFilter(id)}>
                {label}
              </FilterChip>
            ))}
          </div>
        </section>

        <section className="flex flex-col gap-4" aria-labelledby="ksar-page">
          <h2 id="ksar-page" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupPage')}</h2>
          <PageHead
            title={t('ksar.rules')}
            subtitle={t('ksar.helpText')}
            actions={
              <>
                <Button variant="secondary">{t('ksar.importList')}</Button>
                <Button onClick={() => setDrawer(true)}>{t('ksar.addRule')}</Button>
              </>
            }
          />
          <Tabs
            label={t('ksar.rules')}
            value={tab}
            onChange={setTab}
            tabs={[
              { id: 'rules', label: t('ksar.tabRules'), panel: <p className="text-sm text-ink-slate">{t('ksar.helpText')}</p> },
              { id: 'patterns', label: t('ksar.tabPatterns'), panel: <p className="text-sm text-ink-slate">{t('ksar.tabPatterns')}</p> },
            ]}
          />
          <Notice tone="info" title={t('ksar.noticeWaiting')} action={<Button>{t('ksar.accessRequests')}</Button>} />
          <Notice tone="warning" title={t('ksar.noticeWarning')} />
          <Notice tone="viewOnly" title={t('ksar.viewOnly')}>{t('ksar.noticeView')}</Notice>
        </section>

        <section className="flex flex-col gap-3" aria-labelledby="ksar-table">
          <h2 id="ksar-table" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupTable')}</h2>
          <Table>
            <TableToolbar>
              <FilterField label={t('ksar.filterSite')} />
            </TableToolbar>
            <TableFrame label={t('ksar.rules')}>
              <TableHead>
                <TableRow>
                  <TableCell header>{t('ksar.site')}</TableCell>
                  <TableCell header>{t('ksar.rule')}</TableCell>
                  <TableCell header>{t('ksar.appliesTo')}</TableCell>
                </TableRow>
              </TableHead>
              <tbody>
                {rows.map(([host, tone, rule]) => (
                  <TableRow key={host} selected={selectedRow === host} onClick={() => setSelectedRow(host)}>
                    <TableCell host>{host}</TableCell>
                    <TableCell><Chip tone={tone}>{rule}</Chip></TableCell>
                    <TableCell>{t('ksar.everyone')}</TableCell>
                  </TableRow>
                ))}
              </tbody>
            </TableFrame>
            <TablePager from={1} to={5} total={1284} onNext={() => {}} note={t('ksar.helpText')} />
          </Table>
        </section>

        <section className="grid gap-6 lg:grid-cols-2" aria-labelledby="ksar-forms">
          <h2 id="ksar-forms" className="text-[0.8125rem] font-semibold text-ink-slate lg:col-span-2">{t('ksar.groupForms')}</h2>
          <Field id="gallery-host" label={t('ksar.website')} mono leading={<FlaskConicalIcon className="size-4" />} placeholder={t('ksar.hostnamePlaceholder')} hint={t('ksar.helpText')} />
          <Field id="gallery-bad" label={t('ksar.pattern')} mono defaultValue="https://" error={t('ksar.fieldError')} />
          <Toggle checked={on} onChange={setOn} label={t('ksar.toggleLabel')} />
          <Segmented
            label={t('ksar.rule')}
            value={segment}
            onChange={setSegment}
            options={[
              { value: 'allow', label: t('ksar.alwaysAllow') },
              { value: 'block', label: t('ksar.alwaysBlock') },
              { value: 'safe', label: t('ksar.openSafely') },
            ]}
          />
          <div className="lg:col-span-2">
            <RadioCard
              label={t('ksar.rule')}
              name="gallery-rule"
              value={radio}
              onChange={setRadio}
              options={[
                { value: 'allow', title: t('ksar.radioAlways'), description: t('ksar.radioAlwaysDetail') },
                { value: 'safe', title: t('ksar.radioSafe'), description: t('ksar.radioSafeDetail') },
              ]}
            />
          </div>
        </section>

        <section className="flex flex-col gap-4" aria-labelledby="ksar-layers">
          <h2 id="ksar-layers" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupLayers')}</h2>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => setDrawer(true)}>{t('ksar.addRuleTitle')}</Button>
            <Button variant="danger-outline" onClick={() => setDialog(true)}>{t('ksar.removeTitle')}</Button>
            <Button variant="ghost" onClick={() => setToast(true)}>{t('ksar.toastAdded')}</Button>
          </div>
          <div className="grid items-start gap-4 lg:grid-cols-2">
            <Drawer
              inline
              open
              title={t('ksar.addRuleTitle')}
              onClose={() => setDrawer(false)}
              footer={
                <>
                  <Button variant="ghost" onClick={() => setDrawer(false)}>{t('ksar.cancel')}</Button>
                  <Button onClick={() => setToast(true)}>{t('ksar.addRule')}</Button>
                </>
              }
            >
              <Field id="drawer-preview" label={t('ksar.website')} mono placeholder={t('ksar.hostnamePlaceholder')} />
            </Drawer>
            <Dialog
              inline
              open
              danger
              title={t('ksar.removeTitle')}
              description={t('ksar.removeDetail')}
              confirmText="pastebin.com"
              confirmLabel={t('ksar.remove')}
              onClose={() => setDialog(false)}
              onConfirm={() => setToast(true)}
            />
          </div>
          <Drawer
            open={drawer}
            title={t('ksar.addRuleTitle')}
            onClose={() => setDrawer(false)}
            footer={
              <>
                <Button variant="ghost" onClick={() => setDrawer(false)}>{t('ksar.cancel')}</Button>
                <Button onClick={() => { setDrawer(false); setToast(true) }}>{t('ksar.addRule')}</Button>
              </>
            }
          >
            <Field id="drawer-host" label={t('ksar.website')} mono placeholder={t('ksar.hostnamePlaceholder')} />
          </Drawer>
          <Dialog
            open={dialog}
            danger
            title={t('ksar.removeTitle')}
            description={t('ksar.removeDetail')}
            confirmText="pastebin.com"
            confirmLabel={t('ksar.remove')}
            onClose={() => setDialog(false)}
            onConfirm={() => { setDialog(false); setToast(true) }}
          />
          <Toast open={toast} message={t('ksar.toastAdded')} onAction={() => setToast(false)} onClose={() => setToast(false)} />
        </section>

        <section className="grid gap-4 lg:grid-cols-2" aria-labelledby="ksar-states">
          <h2 id="ksar-states" className="text-[0.8125rem] font-semibold text-ink-slate lg:col-span-2">{t('ksar.groupStates')}</h2>
          <div className="rounded-lg border border-seam bg-panel"><State kind="empty" actionLabel={t('ksar.addRule')} onAction={() => setDrawer(true)}>{t('ksar.emptyBody')}</State></div>
          <div className="rounded-lg border border-seam bg-panel"><State kind="error" onAction={() => {}}>{t('ksar.errorBody')}</State></div>
          <div className="rounded-lg border border-seam bg-panel"><State kind="locked" /></div>
          <div className="rounded-lg border border-seam bg-panel"><State kind="skeleton" /></div>
        </section>

        <section className="flex flex-col gap-4" aria-labelledby="ksar-standard">
          <h2 id="ksar-standard" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.standardTitle')}</h2>
          <StandardPage
            title={t('ksar.rules')}
            subtitle={t('ksar.standardSubtitle')}
            actions={<Button onClick={() => showToast(t('ksar.toastAdded'))}>{t('ksar.addRule')}</Button>}
            tab={pageTab}
            onTab={setPageTab}
            tabs={[
              { id: 'rules', label: t('ksar.tabRules') },
              { id: 'patterns', label: t('ksar.tabPatterns') },
            ]}
            honesty={t('ksar.helpText')}
          >
            <p className="text-sm text-ink">
              <MonoText>login.microsoftonline.com</MonoText>
              <span className="mx-2 text-ink-slate">·</span>
              <MonoText>10.0.0.1</MonoText>
            </p>
            <div className="mt-4">
              <TableSkeleton rows={3} columns={3} />
            </div>
          </StandardPage>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-seam bg-panel"><NotAllowed role={t('shell.roleAdmin')} /></div>
            <div className="rounded-lg border border-seam bg-panel"><NotLicensed /></div>
          </div>
          <label className="flex items-center gap-2 text-sm text-ink">
            <input type="checkbox" checked={dirty} onChange={(event) => setDirty(event.target.checked)} />
            {t('ksar.unsavedTitle')}
          </label>
          <UnsavedChangesGuard when={dirty} />
        </section>

        <section className="flex flex-col gap-4" aria-labelledby="ksar-gates">
          <h2 id="ksar-gates" className="text-[0.8125rem] font-semibold text-ink-slate">{t('ksar.groupGates')}</h2>
          <div className="flex flex-wrap gap-4">
            {GATE_VARIANTS.map((variant) => (
              <Gate key={variant} variant={variant} label={variant} note={t('ksar.passedNote')} />
            ))}
          </div>
          <GatePassage
            label={t('ksar.groupGates')}
            steps={[
              { variant: 'passed', label: t('ksar.passed'), note: t('ksar.passedNote') },
              { variant: 'passed', label: t('ksar.categoriesStep'), note: t('ksar.categoriesNote') },
              { variant: 'decided-block', label: t('ksar.aiCheck'), note: t('ksar.aiNote') },
              { variant: 'verdict-block', label: t('ksar.verdictBlock'), note: t('ksar.blockPage') },
            ]}
          />
          <GatePassage
            label={t('ksar.openSafely')}
            steps={[
              { variant: 'skipped', label: t('ksar.passed'), note: t('ksar.skipped') },
              { variant: 'timeout', label: t('ksar.aiCheck'), note: t('ksar.aiTimeout') },
              { variant: 'decided-allow', label: t('ksar.categoriesStep'), note: t('ksar.categoriesNote') },
              { variant: 'verdict-safe', label: t('ksar.verdictSafe'), note: t('ksar.openSafely') },
            ]}
          />
        </section>
      </div>
    </div>
  )
}
