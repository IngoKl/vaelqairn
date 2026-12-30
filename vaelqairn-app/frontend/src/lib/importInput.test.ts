import { describe, expect, it } from 'vitest'
import { prepareInput, readInput } from './importInput'

const har = JSON.stringify({ log: { entries: [{ _resourceType: 'image', response: { content: { mimeType: 'image/png', text: 'AAAA' } } }] } })

describe('prepareInput', () => {
  it('sends pasted text as it is', () => {
    expect(prepareInput("curl 'https://a.example'")).toEqual({ content: "curl 'https://a.example'", file: '', about: '' })
  })

  it('recognizes a recording by its content and leaves its images out', () => {
    const input = prepareInput(har)
    expect(input).toMatchObject({ file: 'Pasted recording', about: '1 request' })
    expect(input.content).not.toContain('AAAA')
    expect(prepareInput('\uFEFF' + har, 'chat.har').file).toBe('chat.har')
  })

  it('says when a .har file is cut off, and leaves other files to the backend', () => {
    expect(() => prepareInput(har.slice(0, -5), 'chat.har')).toThrow('isn')
    expect(prepareInput('<items/>', 'burp.xml')).toMatchObject({ content: '<items/>', about: '8 characters' })
  })
})

describe('readInput', () => {
  it('keeps pasted text that cannot be read, so it can be corrected, but takes no broken file', () => {
    const cut = har.slice(0, -5)
    const pasted = readInput(cut)
    expect(pasted.input).toEqual({ content: cut, file: '', about: '' })
    expect(pasted.error).toBeInstanceOf(Error)
    expect(readInput(cut, 'chat.har')).toMatchObject({ input: null })
    expect(readInput('')).toEqual({ input: null, error: null })
  })
})
