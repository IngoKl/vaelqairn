import { renderToString } from 'react-dom/server'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { describe, expect, it } from 'vitest'
import { ProgressBar } from './status'
import { ErrorBox, FeedbackProvider, Field, guardFor, Input, isolateQuoted, LoadError, Select, Textarea, type LeaveGuard } from './ui'

describe('form primitives', () => {
  it('give every control an id, so browsers can tell the fields apart', () => {
    const out = renderToString(
      <>
        <Input aria-label="A" />
        <Select aria-label="B" />
        <Textarea aria-label="C" />
        <Input id="mine" aria-label="D" />
      </>,
    )
    for (const tag of ['input', 'select', 'textarea']) expect(out).toMatch(new RegExp(`<${tag}[^>]* id="[^"]+"`))
    expect(out).toContain('id="mine"')
  })

  it('label a single control and caption a composite one with plain text', () => {
    const single = renderToString(
      <Field label="Name">
        <Input />
      </Field>,
    )
    const forId = /<label[^>]*for="([^"]+)"/.exec(single)?.[1]
    expect(forId).toBeTruthy()
    expect(single).toContain(`id="${forId}"`)

    // A <label> pointing at nothing is reported as an unassociated label.
    const composite = renderToString(
      <Field label="Tags">
        <div>
          <Input aria-label="Add a tag" />
          <button type="button">Add</button>
        </div>
      </Field>,
    )
    expect(composite).not.toContain('<label')
    expect(composite).toContain('Tags')
  })

  it('mark a required field for screen readers without reading out the asterisk', () => {
    const out = renderToString(
      <Field label="Title" required>
        <Input />
      </Field>,
    )
    expect(out).toMatch(/<input[^>]*aria-required="true"/)
    expect(out).toMatch(/<span[^>]*aria-hidden="true"[^>]*>\*<\/span>/)
  })
})

describe('ProgressBar', () => {
  it('is a progressbar with its value, or a busy one without a known total', () => {
    const known = renderToString(<ProgressBar done={305} total={405} active />)
    expect(known).toContain('role="progressbar"')
    expect(known).toContain('aria-valuenow="305"')
    expect(known).toContain('aria-valuemax="405"')
    expect(known).toContain('aria-label="Run progress"')
    const unknown = renderToString(<ProgressBar done={3} total={0} active />)
    expect(unknown).toContain('role="progressbar"')
    expect(unknown).not.toContain('aria-valuenow')
  })
})

describe('errors', () => {
  it('are announced, and a failed list says it failed instead of looking empty', () => {
    expect(renderToString(<ErrorBox error="Internal Server Error" />)).toContain('role="alert"')
    const out = renderToString(<LoadError what="targets" error={new Error('Internal Server Error')} />)
    expect(out).toContain('Could not load the targets: Internal Server Error')
    expect(renderToString(<LoadError what="targets" error={null} />)).toBe('')
  })
})

describe('leaving with unsaved input', () => {
  const page: LeaveGuard = { prompt: { title: 'Page' } }
  const dialog: LeaveGuard = { prompt: { title: 'Dialog' }, backOnly: true }

  it('asks on any page change for a page, only on Back or Forward for a dialog', () => {
    expect(guardFor([page], 'PUSH', '/a', '/b')).toBe(page)
    expect(guardFor([dialog], 'POP', '/a', '/b')).toBe(dialog)
    // A dialog's own Save may navigate before the dialog has closed: no question then.
    expect(guardFor([dialog], 'PUSH', '/a', '/b')).toBeUndefined()
    expect(guardFor([dialog], 'REPLACE', '/a', '/b')).toBeUndefined()
  })

  it('names the newest guard, and never asks when the page stays', () => {
    expect(guardFor([page, dialog], 'POP', '/a', '/b')).toBe(dialog)
    expect(guardFor([page, dialog], 'PUSH', '/a', '/b')).toBe(page)
    expect(guardFor([page, dialog], 'POP', '/a', '/a')).toBeUndefined()
    expect(guardFor([], 'POP', '/a', '/b')).toBeUndefined()
    // A page that edits what a search parameter picks (a note): another pick leaves it too.
    const editor: LeaveGuard = { prompt: {}, param: 'id' }
    expect(guardFor([editor], 'PUSH', '/n', '/n', '?id=1', '?id=2')).toBe(editor)
    expect(guardFor([editor], 'REPLACE', '/n', '/n', '?id=1', '?id=1&q=x')).toBeUndefined()
  })

  it('renders inside a data router (the app) and outside any router (tests)', () => {
    const router = createMemoryRouter([{ path: '/', element: <FeedbackProvider><p>page</p></FeedbackProvider> }])
    expect(renderToString(<RouterProvider router={router} />)).toContain('page')
    expect(renderToString(<FeedbackProvider><p>bare</p></FeedbackProvider>)).toContain('bare')
  })
})

describe('isolateQuoted', () => {
  it('puts each quoted name in its own bidi isolate, so its direction controls stay inside it', () => {
    const rlo = String.fromCharCode(0x202e)
    const out = renderToString(<p>{isolateQuoted(`Saved “Evil${rlo} name” and “Other”.`)}</p>)
    expect(out).toContain(`“<bdi>Evil${rlo} name</bdi>”`)
    expect(out).toContain('“<bdi>Other</bdi>”')
    expect(isolateQuoted('No names here')).toBe('No names here')
    const node = <b>x</b>
    expect(isolateQuoted(node)).toBe(node)
  })
})
