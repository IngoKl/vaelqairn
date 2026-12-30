// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, StrictMode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { KnowledgeEntry, ModuleInfo, Target } from '../api/types'
import { FeedbackProvider } from '../components/ui'
import { NewRunPage } from './NewRun'

vi.mock('../components/projectScope', async (original) => ({
  ...(await original<typeof import('../components/projectScope')>()),
  useCurrentProject: () => ({ id: 'p1', name: 'Project', target_ids: ['t1', 't2'], canaries: [{ kind: 'secret', value: 'T1-CODE', target_id: 't1' }] }),
}))
// The form shows the parameters as they are; the cards around it are not under test.
vi.mock('../components/SchemaForm', () => ({ SchemaForm: ({ value }: { value: unknown }) => <output>{JSON.stringify(value)}</output> }))
vi.mock('../components/newRun/TargetCard', () => ({ TargetCard: () => null }))
vi.mock('../components/newRun/RunOptionsCard', () => ({ RunOptionsCard: () => null }))
vi.mock('../components/newRun/RunSummaryCard', () => ({ RunSummaryCard: () => null }))
vi.mock('../components/bypasses', () => ({ BypassPicker: () => null, BypassPreview: () => null }))

const module = (id: string, properties: Record<string, unknown>) =>
  ({ id, name: id, description: '', category: 'security', interactive: false, source: 'builtin', prompt_set: 'none', needs: [], params_schema: { properties } }) as unknown as ModuleInfo
const target = (id: string) => ({ id, name: id, purpose: 'target', connector_type: 'http', config: {}, defaults: {}, surfaces: [] }) as unknown as Target
const known = { id: 'k1', kind: 'filter', target_id: 't1', values: ['discount'], status: 'confirmed', source: {}, notes: '', meta: { bypasses: [{ chain: ['rot13'], works: true }] } } as unknown as KnowledgeEntry

let root: Root
beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  vi.spyOn(api.runs, 'estimate').mockReturnValue(new Promise(() => undefined))
  root = createRoot(document.body.appendChild(document.createElement('div')))
})
afterEach(() => {
  act(() => root.unmount())
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe("the project's values in New Run", () => {
  it('follow the target, also after another module was open', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
    qc.setQueryData(keys.meta, {
      modules: [module('a', { bypasses: { type: 'array', default: ['none'], 'x-known-bypasses': true }, codes: { type: 'array', default: [], 'x-canaries': ['secret'] } }), module('b', { trials: { type: 'integer', default: 3 } })],
      connectors: [{ type_id: 'http', display_name: 'HTTP', source: 'builtin', surface_kind: 'chat' }],
      plugins: [],
    })
    qc.setQueryData(keys.targets, [target('t1'), target('t2')])
    qc.setQueryData(keys.promptSets, [])
    qc.setQueryData(keys.settings, {})
    qc.setQueryData(keys.knowledgeList('p1', { status: 'confirmed' }), [known])
    const router = createMemoryRouter([{ path: '/', element: <NewRunPage /> }], { initialEntries: ['/?module=a&target=t1'] })
    await act(async () => {
      root.render(
        <StrictMode>
          <QueryClientProvider client={qc}>
            <FeedbackProvider>
              <RouterProvider router={router} />
            </FeedbackProvider>
          </QueryClientProvider>
        </StrictMode>,
      )
      await Promise.resolve()
    })
    const go = (to: string) => act(() => router.navigate(to))
    const params = () => JSON.parse(document.querySelector('output')!.textContent) as unknown
    const filled = { bypasses: ['none', 'rot13'], codes: ['T1-CODE'] }
    const plain = { bypasses: ['none'], codes: [] }

    expect(params()).toEqual(filled)
    await go('/?module=a&target=t2')
    expect(params()).toEqual(plain)
    await go('/?module=a&target=t1')
    expect(params()).toEqual(filled)
    await go('/?module=b&target=t1')
    expect(params()).toEqual({ trials: 3 })
    await go('/?module=b&target=t2')
    await go('/?module=a&target=t2')
    expect(params()).toEqual(plain)
  })
})
