import { describe, expect, it } from 'vitest'
import { mapNames, placeholderSegments, str, templateText } from './targetConfig'

describe('placeholderSegments', () => {
  it('splits a template into text and placeholders', () => {
    const segs = placeholderSegments('{"message": "{{message}}", "id": "{{ conversation_id }}"}')
    expect(segs.filter((s) => s.placeholder).map((s) => s.text)).toEqual(['{{message}}', '{{ conversation_id }}'])
    expect(segs.map((s) => s.text).join('')).toBe('{"message": "{{message}}", "id": "{{ conversation_id }}"}')
  })
  it('handles text without placeholders and dotted names', () => {
    expect(placeholderSegments('plain')).toEqual([{ text: 'plain', placeholder: false }])
    expect(placeholderSegments('Bearer {{state.token}}')).toEqual([
      { text: 'Bearer ', placeholder: false },
      { text: '{{state.token}}', placeholder: true },
    ])
  })
})

describe('mapNames', () => {
  it('lists the names of a name → value field, never its values', () => {
    const config = { cookies: { session: 'FAKE.SESSION.VALUE', blank: '' }, headers: ['not', 'a', 'map'] }
    expect(mapNames(config, 'cookies')).toEqual(['session', 'blank'])
    expect(mapNames(config, 'headers')).toEqual([])
    expect(mapNames(config, 'missing')).toEqual([])
    expect(mapNames(null, 'cookies')).toEqual([])
  })
})

describe('templateText / str', () => {
  it('renders templates and config values', () => {
    expect(templateText({ a: '{{message}}' })).toBe('{\n  "a": "{{message}}"\n}')
    expect(templateText(null)).toBe('')
    expect(templateText('raw {{message}}')).toBe('raw {{message}}')
    expect(str({ a: 1, b: null }, 'a')).toBe('1')
    expect(str({ a: 1, b: null }, 'b')).toBe('')
    expect(str(null, 'x')).toBe('')
  })
})
