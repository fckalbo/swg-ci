import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import '@/i18n/index.js'
import { Button } from './Button.jsx'
import { Chip } from './Chip.jsx'
import { Dialog, confirmationMatches } from './Dialog.jsx'
import { Drawer } from './Drawer.jsx'
import { Field } from './Field.jsx'
import { FilterChip } from './FilterChip.jsx'
import { FilterField } from './FilterField.jsx'
import { GATE_VARIANTS, Gate } from './Gate.jsx'
import { GatePassage } from './GatePassage.jsx'
import { MonoText } from './MonoText.jsx'
import { NotAllowed } from './NotAllowed.jsx'
import { NotLicensed } from './NotLicensed.jsx'
import { Notice } from './Notice.jsx'
import { PageHead } from './PageHead.jsx'
import { RadioCard } from './RadioCard.jsx'
import { Segmented } from './Segmented.jsx'
import { State } from './State.jsx'
import { StandardPage } from './StandardPage.jsx'
import { Table, TableCell, TableFrame, TableHead, TablePager, TableRow, TableSkeleton, TableToolbar } from './Table.jsx'
import { Tabs } from './Tabs.jsx'
import { Toast } from './Toast.jsx'
import { ToastProvider } from './ToastProvider.jsx'
import { UnsavedChangesGuard } from './UnsavedChangesGuard.jsx'
import { Toggle } from './Toggle.jsx'

const html = (node) => renderToStaticMarkup(node)

describe('Button', () => {
  it('renders every variant without a hard-coded colour', () => {
    for (const variant of ['primary', 'secondary', 'ghost', 'danger', 'danger-outline']) {
      const markup = html(<Button variant={variant}>Go</Button>)
      expect(markup).toContain(`data-variant="${variant}"`)
      expect(markup).toContain('Go')
      expect(markup).not.toMatch(/#00bceb|#0e5a6e/i)
    }
  })
})

describe('Chip', () => {
  it('renders allow, block, open safely, neutral and accent', () => {
    for (const tone of ['allow', 'block', 'safe', 'neutral', 'accent']) {
      expect(html(<Chip tone={tone}>Label</Chip>)).toContain(`data-tone="${tone}"`)
    }
  })
})

describe('Field', () => {
  it('associates the error with the hostname field', () => {
    const markup = html(<Field id="host" label="Website" mono error="Bad" defaultValue="https://" />)
    expect(markup).toContain('aria-invalid="true"')
    expect(markup).toContain('id="host-error"')
    expect(markup).toContain('font-mono')
  })
})

describe('FilterChip', () => {
  it('exposes the selected state', () => {
    expect(html(<FilterChip selected count={7}>All</FilterChip>)).toContain('aria-pressed="true"')
    expect(html(<FilterChip count={1}>Idle</FilterChip>)).toContain('aria-pressed="false"')
  })
})

describe('FilterField', () => {
  it('labels the search box', () => {
    expect(html(<FilterField label="Filter by site" />)).toContain('Filter by site')
  })
})

describe('Tabs', () => {
  it('marks the active tab', () => {
    const markup = html(
      <Tabs
        label="Rules"
        value="rules"
        onChange={() => {}}
        tabs={[
          { id: 'rules', label: 'Rules', panel: 'List' },
          { id: 'other', label: 'Other', panel: 'More' },
        ]}
      />,
    )
    expect(markup).toContain('aria-selected="true"')
    expect(markup).toContain('role="tablist"')
    expect(markup).toContain('List')
  })
})

describe('Segmented', () => {
  it('checks the selected option', () => {
    const markup = html(
      <Segmented
        label="Verdict"
        value="allow"
        onChange={() => {}}
        options={[
          { value: 'allow', label: 'Allow' },
          { value: 'block', label: 'Block' },
        ]}
      />,
    )
    expect(markup).toContain('role="radiogroup"')
    expect(markup).toContain('aria-checked="true"')
  })
})

describe('Toggle', () => {
  it('uses a switch', () => {
    expect(html(<Toggle checked label="Copy" onChange={() => {}} />)).toContain('aria-checked="true"')
    expect(html(<Toggle checked={false} label="Copy" onChange={() => {}} />)).toContain('aria-checked="false"')
  })
})

describe('RadioCard', () => {
  it('selects one card', () => {
    const markup = html(
      <RadioCard
        label="Rule"
        name="rule"
        value="allow"
        onChange={() => {}}
        options={[
          { value: 'allow', title: 'Always allow', description: 'Everyone' },
          { value: 'safe', title: 'Open safely', description: 'Remote browser' },
        ]}
      />,
    )
    expect(markup).toContain('data-selected="true"')
    expect(markup).toContain('Always allow')
  })
})

describe('Table', () => {
  it('renders a selected host row and the pager', () => {
    const markup = html(
      <Table>
        <TableToolbar>
          <FilterField label="Filter" />
        </TableToolbar>
        <TableFrame label="Rules">
          <TableHead>
            <tr>
              <TableCell header>Site</TableCell>
            </tr>
          </TableHead>
          <tbody>
            <TableRow selected>
              <TableCell host>pastebin.com</TableCell>
            </TableRow>
          </tbody>
        </TableFrame>
        <TablePager from={1} to={9} total={1284} onNext={() => {}} />
      </Table>,
    )
    expect(markup).toContain('aria-label="Rules"')
    expect(markup).toContain('data-selected="true"')
    expect(markup).toContain('font-mono')
    expect(markup).toContain('pastebin.com')
    expect(markup).toContain('Showing 1–9 of 1284')
    expect(markup).toContain('disabled')
  })
})

describe('Drawer', () => {
  it('renders a labelled dialog when open', () => {
    const markup = html(
      <Drawer open title="Add a rule" onClose={() => {}}>
        Body
      </Drawer>,
    )
    expect(markup).toContain('role="dialog"')
    expect(markup).toContain('Add a rule')
    expect(markup).toContain('Body')
    expect(html(<Drawer open={false} title="Hidden" onClose={() => {}} />)).toBe('')
  })
})

describe('Dialog', () => {
  it('requires the typed word before confirm is enabled', () => {
    expect(confirmationMatches('', 'pastebin.com')).toBe(false)
    expect(confirmationMatches('pastebin.com', 'pastebin.com')).toBe(true)
    expect(confirmationMatches('anything', undefined)).toBe(true)
    const markup = html(
      <Dialog open danger title="Remove this rule?" confirmText="pastebin.com" onClose={() => {}} onConfirm={() => {}} />,
    )
    expect(markup).toContain('role="alertdialog"')
    expect(markup).toContain('pastebin.com')
    expect(markup).toContain('disabled')
  })
})

describe('Toast', () => {
  it('shows the message and undo action', () => {
    const markup = html(<Toast open message="Rule added" onAction={() => {}} onClose={() => {}} />)
    expect(markup).toContain('role="status"')
    expect(markup).toContain('Rule added')
    expect(markup).toContain('Undo')
  })
})

describe('Notice', () => {
  it('renders info, warning and view only', () => {
    expect(html(<Notice tone="info" title="Waiting" />)).toContain('data-tone="info"')
    expect(html(<Notice tone="warning" title="Fail open" />)).toContain('role="status"')
    expect(html(<Notice tone="viewOnly" roleName="Policy editor" />)).toContain('Policy editor')
  })
})

describe('State', () => {
  it('renders empty, error, locked and skeleton', () => {
    expect(html(<State kind="empty" />)).toContain('data-kind="empty"')
    expect(html(<State kind="error" />)).toContain('role="alert"')
    expect(html(<State kind="locked" />)).toContain('licence')
    expect(html(<State kind="skeleton" />)).toContain('aria-busy="true"')
  })
})

describe('StandardPage', () => {
  it('stacks a head, tabs and an honesty note', () => {
    const markup = html(
      <StandardPage
        title="Rules"
        subtitle="One sentence."
        tab="rules"
        onTab={() => {}}
        tabs={[{ id: 'rules', label: 'Rules', panel: 'List' }]}
        honesty="Detect only."
      >
        <MonoText>10.0.0.1</MonoText>
      </StandardPage>,
    )
    expect(markup).toContain('Rules')
    expect(markup).toContain('Detect only.')
    expect(markup).toContain('dir="ltr"')
    expect(markup).toContain('10.0.0.1')
  })
})

describe('NotAllowed and NotLicensed', () => {
  it('names the role and the licence limit', () => {
    expect(html(<NotAllowed role="Admin" />)).toContain('Admin')
    expect(html(<NotLicensed />)).toContain('licence')
  })
})

describe('TableSkeleton', () => {
  it('is busy, not a spinner', () => {
    expect(html(<TableSkeleton rows={2} columns={2} />)).toContain('aria-busy="true"')
  })
})

describe('UnsavedChangesGuard', () => {
  it('stays quiet until the form is dirty', () => {
    const markup = html(
      <MemoryRouter>
        <UnsavedChangesGuard when={false} />
      </MemoryRouter>,
    )
    expect(markup).toBe('')
  })
})

describe('ToastProvider', () => {
  it('renders children', () => {
    expect(html(<ToastProvider><p>Saved</p></ToastProvider>)).toContain('Saved')
  })
})

describe('PageHead', () => {
  it('puts the title first, with no eyebrow', () => {
    const markup = html(<PageHead title="Rules" subtitle="Plain words." actions={<button type="button">Add</button>} />)
    expect(markup.indexOf('<h1')).toBeLessThan(markup.indexOf('Plain words.'))
    expect(markup).not.toContain('uppercase')
    expect(markup).toContain('Add')
  })
})

describe('Gate', () => {
  it('renders every passage variant', () => {
    expect(GATE_VARIANTS).toEqual([
      'passed',
      'decided-block',
      'decided-allow',
      'timeout',
      'skipped',
      'verdict-block',
      'verdict-allow',
      'verdict-safe',
    ])
    for (const variant of GATE_VARIANTS) {
      expect(html(<Gate variant={variant} label={variant} note="note" />)).toContain(`data-variant="${variant}"`)
    }
    const passage = html(
      <GatePassage
        label="How this site was checked"
        steps={[
          { variant: 'passed', label: 'Lists' },
          { variant: 'timeout', label: 'AI' },
          { variant: 'verdict-allow', label: 'Allow' },
        ]}
      />,
    )
    expect(passage).toContain('How this site was checked')
    expect(passage).toContain('data-variant="timeout"')
    expect(html(<Gate variant="skipped" label="Skipped" />)).toContain('opacity-45')
  })
})
