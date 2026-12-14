import { Notice } from './Notice.jsx'
import { PageHead } from './PageHead.jsx'
import { Tabs } from './Tabs.jsx'

/**
 * The page every domain agent starts from: head, optional tabs, optional honesty note, then the work.
 * @param {{
 *   title: string,
 *   subtitle?: string,
 *   actions?: import('react').ReactNode,
 *   tabs?: { id: string, label: string, panel?: import('react').ReactNode }[],
 *   tab?: string,
 *   onTab?: (id: string) => void,
 *   notice?: import('react').ReactNode,
 *   honesty?: string,
 *   children?: import('react').ReactNode,
 * }} props
 */
export function StandardPage({ title, subtitle, actions, tabs, tab, onTab, notice, honesty, children }) {
  return (
    <div className="flex flex-col gap-5">
      <PageHead title={title} subtitle={subtitle} actions={actions} />
      {tabs && tab && onTab ? <Tabs label={title} tabs={tabs} value={tab} onChange={onTab} /> : null}
      {notice}
      {honesty ? <Notice tone="info" title={honesty} /> : null}
      {children}
    </div>
  )
}
