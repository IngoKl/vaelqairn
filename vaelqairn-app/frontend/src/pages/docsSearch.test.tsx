// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DocsPage } from './Docs'

beforeEach(() => vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true))
afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

it('opens a search result as one step of the history', async () => {
  const router = createMemoryRouter([{ path: '/handbook/*', element: <DocsPage /> }], { initialEntries: ['/handbook'] })
  const root = createRoot(document.body.appendChild(document.createElement('div')))
  act(() => root.render(<RouterProvider router={router} />))
  const input = document.querySelector<HTMLInputElement>('input[type=search]')!
  act(() => {
    input.focus()
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, 'jailbreak')
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
  const hit = document.querySelector<HTMLAnchorElement>('[role=option] a')!
  await act(async () => {
    hit.click()
    await Promise.resolve()
  })
  expect(router.state.location.pathname).toMatch(/^\/handbook\/./)
  expect(document.querySelector('[role=listbox]')).toBeNull()
  await act(() => router.navigate(-1))
  expect(router.state.location.pathname).toBe('/handbook')
  act(() => root.unmount())
})
