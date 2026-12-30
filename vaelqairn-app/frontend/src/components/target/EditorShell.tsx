import type { ReactNode } from 'react'
import { Page } from '../Layout'
import { Dialog, useGuardedClose, useLeaveGuard, type DiscardPrompt } from '../ui'

/** Where an editor is shown: on a page of its own, or over another one. */
export type EditorLayout = 'page' | 'dialog'

/** How the editor's own Cancel button closes it. On a page, leaving asks by itself. */
export function useEditorClose(layout: EditorLayout, onClose: () => void, dirty: boolean, prompt?: DiscardPrompt): () => void {
  const guarded = useGuardedClose((open) => !open && onClose(), dirty, prompt)
  return layout === 'page' ? onClose : () => void guarded(false)
}

/**
 * The frame of a target's editor and of the import: the same content as a page (with room for ``aside``, which stays in
 * view) or as a dialog.
 */
export function EditorShell({
  layout,
  title,
  description,
  breadcrumb,
  footer,
  aside,
  dirty,
  discardPrompt,
  onClose,
  children,
}: {
  layout: EditorLayout
  title: string
  description?: ReactNode
  breadcrumb?: ReactNode
  footer: ReactNode
  aside?: ReactNode
  dirty: boolean
  discardPrompt?: DiscardPrompt
  onClose: () => void
  children: ReactNode
}) {
  if (layout === 'dialog') {
    return (
      <Dialog open wide onOpenChange={(v) => !v && onClose()} dirty={dirty} discardPrompt={discardPrompt} title={title} description={description} footer={footer}>
        {children}
      </Dialog>
    )
  }
  return (
    <PageShell title={title} description={description} breadcrumb={breadcrumb} footer={footer} aside={aside} dirty={dirty} discardPrompt={discardPrompt}>
      {children}
    </PageShell>
  )
}

function PageShell({ title, description, breadcrumb, footer, aside, dirty, discardPrompt, children }: { title: string; description?: ReactNode; breadcrumb?: ReactNode; footer: ReactNode; aside?: ReactNode; dirty: boolean; discardPrompt?: DiscardPrompt; children: ReactNode }) {
  // ``from``: /targets/new shows the chooser and the editor at one path, so Back from the editor changes only that.
  useLeaveGuard(dirty, { body: 'What you entered here has not been saved and will be lost.', ...discardPrompt }, false, 'from')
  return (
    <Page title={title} subtitle={description} breadcrumb={breadcrumb} wide={!!aside}>
      <div className={aside ? 'grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(340px,420px)]' : undefined}>
        <div className="min-w-0">{children}</div>
        {aside && <aside className="min-w-0 xl:sticky xl:top-4 xl:max-h-[calc(100vh-6rem)] xl:overflow-y-auto">{aside}</aside>}
      </div>
      <div className="sticky bottom-0 z-20 -mx-6 mt-5 flex flex-wrap justify-end gap-2 border-t border-line bg-bg px-6 py-3">{footer}</div>
    </Page>
  )
}
