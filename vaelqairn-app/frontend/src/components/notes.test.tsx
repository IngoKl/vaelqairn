import { renderToString } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { NoteForm } from './notes'

describe('NoteForm', () => {
  const value = { title: 'T', body: 'B', pinned: false, in_report: false }

  it('locks its fields while saving, so nothing typed meanwhile is lost when it closes', () => {
    expect(renderToString(<NoteForm value={value} onChange={() => undefined} saving />)).toMatch(/<fieldset disabled=""/)
    expect(renderToString(<NoteForm value={value} onChange={() => undefined} />)).not.toMatch(/<fieldset disabled/)
  })
})
