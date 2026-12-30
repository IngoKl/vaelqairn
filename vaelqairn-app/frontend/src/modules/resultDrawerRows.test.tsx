// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import type { Result, Run } from '../api/types'
import { FeedbackProvider } from '../components/ui'
import { PivotView } from './batch'
import type { ModuleViewProps } from './common'
import { TranscriptsView } from './conversation'

const run = { id: 'r1', project_id: 'p1', module: 'batch', status: 'running', params: {}, summary: {} } as unknown as Run
const result = (id: number, prompt: number) =>
  ({ id, seq: id, run_id: 'r1', case_key: `p${prompt}`, prompt_index: prompt, repetition: 0, turn_index: 0, variables: {}, input_text: `Question ${id}`, output_text: `Answer ${id}`, outcome: 'ok', started_at: '2026-01-01T00:00:00Z', meta: {}, extra: {}, scores: {} }) as unknown as Result

beforeEach(() => vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true))
afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it.each([
  ['pivot', PivotView],
  ['transcripts', TranscriptsView],
])('%s: the open result stays when a live run adds one before it', async (_name, View: (p: ModuleViewProps) => React.ReactNode) => {
  vi.spyOn(api.results, 'get').mockImplementation(() => new Promise(() => undefined))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  const root = createRoot(document.body.appendChild(document.createElement('div')))
  const render = (results: Result[]) =>
    act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <FeedbackProvider>
              <View run={run} results={results} />
            </FeedbackProvider>
          </MemoryRouter>
        </QueryClientProvider>,
      )
      await new Promise((r) => setTimeout(r, 30))
    })
  const late = result(1, 1)
  await render([late])
  const cell = [...document.querySelectorAll<HTMLElement>('button, [role="button"]')].find((b) => b.textContent?.includes('Answer 1'))!
  await act(async () => {
    cell.click()
    await new Promise((r) => setTimeout(r, 30))
  })
  const drawer = () => document.querySelector('[role="dialog"]')!.textContent
  expect(drawer()).toContain('Answer 1')
  // Prompt 0 answers later but is listed first.
  await render([late, result(2, 0)])
  expect(drawer()).toContain('Answer 1')
  expect(drawer()).not.toContain('Answer 2')
  act(() => root.unmount())
})
