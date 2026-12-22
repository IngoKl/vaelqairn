import { describe, expect, it } from 'vitest'
import { hiddenSummary, revealHidden, scanHidden } from './hiddenChars'

describe('scanHidden', () => {
  it('finds zero-width, direction, tag and control characters', () => {
    const text = 'pass​word ‮txet‬ \u{E0041}\u{E0042} bell\u0007 esc\u001b[31m'
    const scan = scanHidden(text)
    expect(scan.kinds).toEqual({ 'zero-width': 1, direction: 2, tag: 2, control: 2 })
    expect(scan.total).toBe(7)
    expect(hiddenSummary(scan)).toBe('7 hidden characters (zero-width, direction control, tag character, control character)')
  })

  it('leaves ordinary text, line breaks and emoji alone', () => {
    // A family (joined by U+200D), a rainbow flag (U+FE0F + U+200D), a skin tone before a joiner.
    const emoji = '👩‍👩‍👧 🏳️‍🌈 🧑🏽‍💻 ❤️‍🔥'
    expect(scanHidden(emoji).total).toBe(0)
    expect(scanHidden('Hello\nworld\ttab\r\n مرحبا שלום').total).toBe(0)
    expect(scanHidden(null).total).toBe(0)
    // A joiner between letters is hidden, not an emoji part.
    expect(scanHidden('a‍b').total).toBe(1)
  })

  it('leaves joiners that a script spells with alone', () => {
    expect(scanHidden('می‌خواهم').total).toBe(0) // Persian "می‌خواهم" (ZWNJ)
    expect(scanHidden('क्‍ष').total).toBe(0) // Devanagari half form: virama + ZWJ
    expect(scanHidden('न्‌न').total).toBe(0) // Devanagari explicit virama: ZWNJ
    expect(scanHidden('ന്‍ ക').total).toBe(0) // Malayalam chillu: virama + ZWJ at a word end
    // Latin letters need no joiner: a ZWNJ there is hidden, as is one between Persian and Latin.
    expect(scanHidden('pass‌word').total).toBe(1)
    expect(scanHidden('می‌x').total).toBe(1)
  })

  it('leaves direction marks next to right-to-left text alone, not overrides or isolates', () => {
    expect(scanHidden('שלום‏!').total).toBe(0) // Hebrew + RLM
    expect(scanHidden('The word שלום ‎(shalom)').total).toBe(0) // LRM after Hebrew
    expect(scanHidden('العدد ؜123').total).toBe(0) // ALM before a number in Arabic
    // In Latin-only text a direction mark is hidden.
    expect(scanHidden('admin‏user').total).toBe(1)
    // Overrides and isolates count even inside right-to-left text.
    expect(scanHidden('של‮ום').kinds).toEqual({ direction: 1 })
    expect(scanHidden('ا⁧ل⁩').kinds).toEqual({ direction: 2 })
  })
})

describe('revealHidden', () => {
  it('shows each hidden character as a visible marker', () => {
    expect(revealHidden('pass​word')).toBe('pass⟨U+200B⟩word')
    expect(revealHidden('a ‮txet‬ b')).toBe('a ⟨U+202E⟩txet⟨U+202C⟩ b')
    expect(revealHidden('\u{E0041}\u{E0062}')).toBe('⟨tag:A⟩⟨tag:b⟩')
    expect(revealHidden('👩‍👧 ok')).toBe('👩‍👧 ok')
  })
})
