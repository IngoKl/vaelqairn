import { useState } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { useOnChange, useResetOnOpen } from './useOnChange'

// Server rendering covers the first render; later renders follow the same comparison.
function Probe({ value, initial }: { value: string; initial: boolean }) {
  const [seen, setSeen] = useState<string[]>([])
  useOnChange(value, (v) => setSeen((s) => [...s, v]), initial)
  return <span>{seen.join(',') || 'none'}</span>
}

function Dialog({ open }: { open: boolean }) {
  const [text, setText] = useState('stale')
  useResetOnOpen(open, () => setText('fresh'))
  return <span>{text}</span>
}

describe('useOnChange', () => {
  it('leaves the first render alone unless asked', () => {
    expect(renderToStaticMarkup(<Probe value="a" initial={false} />)).toBe('<span>none</span>')
    expect(renderToStaticMarkup(<Probe value="a" initial />)).toBe('<span>a</span>')
  })

  it('resets a dialog that mounts open, and not one that mounts closed', () => {
    expect(renderToStaticMarkup(<Dialog open />)).toBe('<span>fresh</span>')
    expect(renderToStaticMarkup(<Dialog open={false} />)).toBe('<span>stale</span>')
  })
})
