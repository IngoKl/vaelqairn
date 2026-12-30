// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { keys } from '../../api/hooks'
import type { Project } from '../../api/types'
import { FeedbackProvider } from '../ui'
import { StartForm } from './StartForm'

// What the form's controls do to each other, and what would be lost on the way out.

const PROJECT = { id: 'p1', name: 'Project', target_ids: [], runs: [], scope: { hosts: [], excluded: [] } } as unknown as Project

let root: Root

const doing = (step: () => void) =>
  act(() => {
    step()
    return Promise.resolve()
  })
/** The checkbox whose label starts with this text. */
function box(text: string): HTMLInputElement {
  const label = [...document.querySelectorAll('label')].find((l) => l.textContent?.trim().startsWith(text))
  const found = label?.htmlFor ? document.getElementById(label.htmlFor) : label?.querySelector('input')
  if (!found) throw new Error(`No checkbox labelled ${text}`)
  return found as HTMLInputElement
}
const button = (text: string) => [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)
const link = (text: string) => [...document.querySelectorAll('a')].find((a) => a.textContent?.trim() === text)

beforeEach(async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  root = createRoot(document.body.appendChild(document.createElement('div')))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  qc.setQueryData(keys.targets, [])
  qc.setQueryData(keys.promptSets, [])
  await doing(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <FeedbackProvider>
          <MemoryRouter>
            <StartForm project={PROJECT} />
          </MemoryRouter>
        </FeedbackProvider>
      </QueryClientProvider>,
    )
  })
})

afterEach(async () => {
  await doing(() => root.unmount())
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('StartForm', () => {
  it('keeps what was typed when a link leads to another page', async () => {
    expect(link('Add a Helper Model')?.target).toBe('_blank')
    expect(link('Create One')?.target).toBe('_blank') // prompt sets
    await doing(() => button('Existing Targets')?.click())
    expect([...document.querySelectorAll('a')].map((a) => a.target)).toEqual(['_blank', '_blank', '_blank'])
  })

  it('shows the browser window for a login by hand, and goes back to your own choice after it', async () => {
    const window_ = () => box('Show the Browser Window')
    await doing(() => button('Add Login')?.click())
    await doing(() => box('I Log In Myself').click())
    expect([window_().checked, window_().disabled]).toEqual([true, true])
    expect(document.body.textContent).toContain('Needed while you log in yourself.')

    await doing(() => box('I Log In Myself').click())
    expect([window_().checked, window_().disabled]).toEqual([false, false])
    await doing(() => box('I Log In Myself').click())
    await doing(() => button('Remove')?.click())
    expect(window_().checked).toBe(false)

    // A window you asked for yourself stays.
    await doing(() => window_().click())
    await doing(() => button('Add Login')?.click())
    await doing(() => box('I Log In Myself').click())
    await doing(() => button('Remove')?.click())
    expect(window_().checked).toBe(true)
  })
})
