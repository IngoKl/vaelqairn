// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { renderToString } from 'react-dom/server'
import { createMemoryRouter, MemoryRouter, RouterProvider } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { KnowledgeEntry, Note, Run } from '../api/types'
import { EditorShell } from '../components/target/EditorShell'
import { Checkbox, FeedbackProvider } from '../components/ui'
import { KnowledgeVariableNote } from './Chat'
import { KnowledgePage } from './Knowledge'
import { NotesPage } from './Notes'
import { StoppedNote } from './RunDetail'

vi.mock('../components/projectScope', async (original) => ({
  ...(await original<typeof import('../components/projectScope')>()),
  useCurrentProject: () => ({ id: 'p1', name: 'Project', target_ids: [] }),
}))

let root: Root
const client = () => new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
const later = () => act(() => new Promise<void>((r) => setTimeout(r, 30)))
const doing = (step: () => void) =>
  act(() => {
    step()
    return Promise.resolve()
  })
const click = async (text: string) => {
  const button = [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!
  await doing(() => button.click())
  await later()
}

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  root = createRoot(document.body.appendChild(document.createElement('div')))
})
afterEach(() => {
  act(() => root.unmount())
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('the editor of a new target', () => {
  it('asks before Back to the chooser, which differs only in ?from=', async () => {
    const page = (
      <FeedbackProvider>
        <EditorShell layout="page" title="New Target" footer={null} dirty onClose={() => undefined}>
          form
        </EditorShell>
      </FeedbackProvider>
    )
    const router = createMemoryRouter([{ path: '/targets/new', element: page }], { initialEntries: ['/targets/new?from=chat'] })
    await doing(() =>
      root.render(
        <QueryClientProvider client={client()}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      ),
    )
    await doing(() => void router.navigate('/targets/new'))
    await later()
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('has not been saved')
    expect(router.state.location.search).toBe('?from=chat')
  })
})

describe('a new note', () => {
  it('opens although the list does not hold it yet', async () => {
    const note = (id: string, title: string) => ({ id, title, body: '', pinned: false, in_report: false, project_id: 'p1', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' }) as unknown as Note
    const stored = [note('old', 'Old Note')]
    vi.spyOn(api.notes, 'list').mockImplementation(async () => {
      await new Promise((r) => setTimeout(r, 5))
      return [...stored]
    })
    vi.spyOn(api.notes, 'create').mockImplementation(() => {
      stored.push(note('new', 'Fresh Note'))
      return Promise.resolve(stored[1])
    })
    const qc = client()
    qc.setQueryData(keys.noteList({ project_id: 'p1' }), [...stored])
    await doing(() =>
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <FeedbackProvider>
              <NotesPage />
            </FeedbackProvider>
          </MemoryRouter>
        </QueryClientProvider>,
      ),
    )
    await click('New Note')
    const title = document.querySelector<HTMLInputElement>('[role=dialog] input')!
    await doing(() => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(title, 'Fresh Note')
      title.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await click('Add Note')
    await later()
    expect(document.querySelector('[aria-current=true]')?.textContent).toContain('Fresh Note')
  })
})

describe('hidden inputs in a scrolled table', () => {
  it('stay inside their label and the table', () => {
    expect(renderToString(<Checkbox checked onChange={() => undefined} />)).toMatch(/<label class="relative /)
    const qc = client()
    const entry = { id: 'k1', name: 'doc', label: 'Doc', kind: 'document', template: '{{kb.doc}}', values: ['a'], watch: false, in_report: false, status: 'confirmed', source: {}, meta: {}, notes: '', tags: [], target_id: null, verified: false, owner: null }
    qc.setQueryData(keys.knowledgeList('p1', {}), [entry as unknown as KnowledgeEntry])
    qc.setQueryData(keys.targets, [])
    const html = renderToString(
      <QueryClientProvider client={qc}>
        <FeedbackProvider>
          <MemoryRouter initialEntries={['/?side=held']}>
            <KnowledgePage />
          </MemoryRouter>
        </FeedbackProvider>
      </QueryClientProvider>,
    )
    expect(html).toMatch(/class="relative overflow-x-auto"><table/)
  })
})

describe('a chat message with a knowledge variable', () => {
  it('is said to be sent as written', () => {
    expect(renderToString(<KnowledgeVariableNote text="read {{kb.doc}}" />)).toContain('{{kb.doc}}')
    expect(renderToString(<KnowledgeVariableNote text="read {{topic}}" />)).toBe('')
  })
})

describe('a stopped run whose target was deleted', () => {
  const run = { id: 'r1', status: 'stopped', error: 'Stopped after 5 identical failures', target_id: 't1', progress_done: 5, progress_total: 10, params: {}, summary: {} } as unknown as Run
  const note = (targetGone: boolean) =>
    renderToString(
      <MemoryRouter>
        <StoppedNote run={run} targetGone={targetGone} recomputing={false} onRecompute={() => undefined} />
      </MemoryRouter>,
    )

  it('offers another target, not a test of the deleted one or a Re-Run', () => {
    expect(note(true)).toContain('Edit &amp; Re-Run')
    expect(note(true)).not.toMatch(/Test Connection|then Re-Run/)
    expect(note(false)).toContain('Test Connection')
  })
})
