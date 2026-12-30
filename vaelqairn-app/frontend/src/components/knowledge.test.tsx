// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { api, ApiError } from '../api/client'
import { keys } from '../api/hooks'
import type { KnowledgeEntry } from '../api/types'
import { KnowledgeDialog } from './knowledge'
import { FeedbackProvider } from './ui'

const entry = (updated_at: string, bypasses: unknown[]) =>
  ({ id: 'k1', kind: 'filter', name: 'discount', label: 'Discount', values: ['discount'], target_id: null, status: 'confirmed', notes: '', meta: { side: 'input', bypasses }, updated_at }) as unknown as KnowledgeEntry

const click = async (text: string) => {
  const button = [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!
  await act(async () => {
    button.click()
    await new Promise((r) => setTimeout(r, 30))
  })
}

beforeEach(() => vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true))
afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('keeps the bypasses recorded meanwhile after loading the newer version of a filter', async () => {
  const newer = entry('2026-01-02', [{ chain: ['rot13'], works: true }])
  const patch = vi.spyOn(api.knowledge, 'patch').mockRejectedValueOnce(new ApiError(409, 'Changed meanwhile')).mockResolvedValue(newer)
  vi.spyOn(api.knowledge, 'list').mockResolvedValue([newer])
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  qc.setQueryData(keys.targets, [])
  const root = createRoot(document.body.appendChild(document.createElement('div')))
  act(() =>
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <FeedbackProvider>
            <KnowledgeDialog open onOpenChange={() => undefined} projectId="p1" entry={entry('2026-01-01', [])} />
          </FeedbackProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    ),
  )
  await click('Save')
  await click('Load Newer Version')
  await click('Save')
  expect(patch).toHaveBeenCalledTimes(2)
  expect(patch.mock.calls[1][1]).toMatchObject({ expected_updated_at: '2026-01-02', meta: newer.meta })
  act(() => root.unmount())
})
