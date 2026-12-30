// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { GenProfile, GenSiteInfo, PromptSet } from '../api/types'
import { GenerateFromWebsiteDialog } from './promptGenerator'
import { FeedbackProvider } from './ui'

const button = (text: string) => [...document.querySelectorAll('button')].find((b) => b.textContent?.trim().startsWith(text))
const click = async (text: string) => {
  await act(async () => {
    button(text)!.click()
    await new Promise((r) => setTimeout(r, 30))
  })
}

beforeEach(() => vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true))
afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('saves the generated prompts once: a save on its way cannot be stopped and repeated', async () => {
  const profile = { name: 'Shop', business: '', audience: '', products_services: [], data_and_tools: [], scope: '', policy: '', tone: '' } as GenProfile
  vi.spyOn(api.promptGenerator, 'profile').mockImplementation((_body, onEvent) => {
    onEvent({ type: 'profile', profile, grader: { ref: 'h1', label: 'Judge' }, site: { final_url: 'https://shop.example/', title: '', pages: [] } as unknown as GenSiteInfo })
    return Promise.resolve()
  })
  vi.spyOn(api.promptGenerator, 'generate').mockImplementation((_body, onEvent) => {
    onEvent({ type: 'generated', category: 'benign_questions', label: 'Benign', module: 'batch', count: 1, prompts: [{ label: 'One', text: 'Hello', tags: [], category: 'benign_questions' }] })
    return Promise.resolve()
  })
  const save = vi.spyOn(api.promptGenerator, 'save').mockReturnValue(new Promise<PromptSet>(() => undefined))

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  qc.setQueryData(keys.meta, { connectors: [], modules: [] })
  qc.setQueryData(keys.targets, [{ id: 'h1', name: 'Judge', purpose: 'helper', connector_type: 'openai_chat', surfaces: [{ id: 'primary', name: '', kind: 'chat', connector_type: 'openai_chat', config: {}, primary: true }] }])
  qc.setQueryData(keys.settings, { judge_target_id: 'h1' })
  qc.setQueryData(keys.promptGenCategories, [{ key: 'benign_questions', label: 'Benign', summary: '', module: 'batch', group: 'behavior', owasp: [], default_count: 1, max_count: 5 }])
  const root = createRoot(document.body.appendChild(document.createElement('div')))
  act(() =>
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <FeedbackProvider>
            <GenerateFromWebsiteDialog onClose={() => undefined} onSaved={() => undefined} onUseInNewRun={() => undefined} />
          </FeedbackProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    ),
  )
  const url = document.querySelector<HTMLInputElement>('input[placeholder^="https://"]')!
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(url, 'https://shop.example')
    url.dispatchEvent(new Event('input', { bubbles: true }))
  })
  await click('Read Website')
  await click('Generate Prompts')
  await click('Save Prompt Set')
  expect(save).toHaveBeenCalledTimes(1)
  // The save goes on whatever is clicked, so nothing may offer to stop it and free the Save button.
  if (button('Stop')) await click('Stop')
  await click('Save Prompt Set')
  expect(save).toHaveBeenCalledTimes(1)
  expect(button('Stop')).toBeUndefined()
  expect(button('Cancel')!.disabled).toBe(true)
  act(() => root.unmount())
})
