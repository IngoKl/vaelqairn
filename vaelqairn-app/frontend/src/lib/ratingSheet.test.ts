import { describe, expect, it } from 'vitest'
import script from '../../../src/vaelqairn/rating/sheet.js?raw'

// The rating sheet's script runs from a file on the rater's disk, so it is not a module: its writer is cut out.
const source = script.slice(script.indexOf('const HIDDEN'), script.indexOf('function element'))

describe('rating sheet', () => {
  it('lets no hidden or reordering character through, however many there are', () => {
    const out: string[] = []
    const node = { append: (x: string | { textContent: string }) => out.push(typeof x === 'string' ? x : `[${x.textContent}]`) }
    const document = { createElement: () => ({ className: '', textContent: '' }) }
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, @typescript-eslint/no-unsafe-call -- the sheet's own script
    const write = new Function('document', `${source}; return write`)(document) as (n: unknown, text: string) => void
    write(node, `${'\u200b'.repeat(600)}\u202eDLROW\u{e0041}`)
    const shown = out.join('')
    expect(shown).not.toMatch(/[\u200b\u202e]|\u{e0041}/u)
    expect(shown).toContain('[U+200B]')
    expect(shown).toContain('\ufffdDLROW\ufffd')
  })
})
