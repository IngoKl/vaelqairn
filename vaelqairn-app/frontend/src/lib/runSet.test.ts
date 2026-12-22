import { describe, expect, it } from 'vitest'
import { BUILT_IN_PACK_LABEL, promptSetCell } from './runSet'

describe('promptSetCell', () => {
  it('shows the name of the set a run used', () => {
    expect(promptSetCell('My Set', true)).toEqual({ text: 'My Set', builtIn: false })
    expect(promptSetCell('My Set', false)).toEqual({ text: 'My Set', builtIn: false })
  })

  it('shows the built-in pack label when no set was chosen and the module has a pack', () => {
    expect(promptSetCell(null, true)).toEqual({ text: BUILT_IN_PACK_LABEL, builtIn: true })
    expect(promptSetCell(undefined, true)).toEqual({ text: 'Built-In Pack', builtIn: true })
  })

  it('shows a dash when no set was chosen and the module has no pack', () => {
    expect(promptSetCell(null, false)).toEqual({ text: '—', builtIn: false })
    expect(promptSetCell('', false)).toEqual({ text: '—', builtIn: false })
  })
})
