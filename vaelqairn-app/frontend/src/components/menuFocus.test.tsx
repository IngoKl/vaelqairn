// @vitest-environment happy-dom
import { act, lazy, Suspense, useState } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Button, Dialog, Menu, MenuItem } from './ui'

// A dialog opened from a menu item: the item is gone when it closes, the menu's button is not.

let root: Root

const later = () => act(() => new Promise<void>((r) => setTimeout(r, 20)))
const press = (el: Element, key: string) =>
  act(() => {
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }))
    return Promise.resolve()
  })
const byText = (selector: string, text: string) => [...document.querySelectorAll<HTMLElement>(selector)].find((e) => e.textContent === text)!

// Loaded on first use, like the sidebar's New Project.
const loadedDialog = () => lazy(() => Promise.resolve({ default: Dialog }))

function Page({ OnDemand }: { OnDemand?: ReturnType<typeof loadedDialog> }) {
  const [open, setOpen] = useState(false)
  const [once, setOnce] = useState(false)
  if (open && !once) setOnce(true)
  return (
    <main tabIndex={-1}>
      <Menu trigger={<Button>More</Button>}>
        <MenuItem onSelect={() => setOpen(true)}>Delete</MenuItem>
      </Menu>
      {OnDemand ? (
        <Suspense fallback={null}>
          {once && (
            <OnDemand open={open} onOpenChange={setOpen} title="Delete?">
              <input autoFocus />
            </OnDemand>
          )}
        </Suspense>
      ) : (
        <Dialog open={open} onOpenChange={setOpen} title="Delete?">
          <input />
        </Dialog>
      )}
    </main>
  )
}

async function openFromMenu(OnDemand?: ReturnType<typeof loadedDialog>) {
  await act(() => {
    root.render(<Page OnDemand={OnDemand} />)
    return Promise.resolve()
  })
  const trigger = byText('button', 'More')
  trigger.focus()
  await press(trigger, 'Enter')
  await later()
  const item = byText('[role=menuitem]', 'Delete')
  item.focus()
  await press(item, 'Enter')
  await later()
  expect(document.querySelector('[role=dialog]')).not.toBeNull()
  return trigger
}
async function escape() {
  await press(document.activeElement!, 'Escape')
  await later()
  expect(document.querySelector('[role=dialog]')).toBeNull()
}

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  window.history.replaceState(null, '', '/a')
  root = createRoot(document.body.appendChild(document.createElement('div')))
})
afterEach(() => {
  act(() => root.unmount())
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('a dialog opened from a menu', () => {
  it('returns the focus to that button when the dialog is loaded on demand', async () => {
    const trigger = await openFromMenu(loadedDialog())
    await escape()
    expect(document.activeElement).toBe(trigger)
  })

  it('returns the focus to the button that opened the menu', async () => {
    const trigger = await openFromMenu()
    await escape()
    expect(document.activeElement).toBe(trigger)
  })

  it('leaves the focus to the page after a navigation', async () => {
    const trigger = await openFromMenu()
    window.history.pushState(null, '', '/b')
    await escape()
    expect(document.activeElement).not.toBe(trigger)
  })
})
