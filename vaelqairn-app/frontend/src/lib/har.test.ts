import { describe, expect, it } from 'vitest'
import { looksLikeHar, parseHar, requestCount, slimHar } from './har'

const entry = (type: string | undefined, mimeType: string, text: string) => ({
  ...(type ? { _resourceType: type } : {}),
  request: { url: 'https://chat.example/x' },
  response: { status: 200, content: { mimeType, text } },
})
const contents = (har: Record<string, unknown>) => (har.log as { entries: { response: { content: object } }[] }).entries.map((e) => 'text' in e.response.content)

describe('looksLikeHar', () => {
  it('tells a recording from a cURL command', () => {
    expect(looksLikeHar('\n{\n  "log": {"entries": []}}')).toBe(true)
    expect(looksLikeHar(`curl 'https://chat.example' --data-raw '{"log": 1}'`)).toBe(false)
    expect(looksLikeHar('{"message": "Hi"}')).toBe(false)
  })
})

describe('slimHar', () => {
  it('drops the contents of static files and keeps every request in its place', () => {
    const har = { log: { version: '1.2', entries: [entry('script', 'text/javascript', 'x'), entry('fetch', 'application/json', '{}'), entry(undefined, 'image/png', 'x'), entry(undefined, 'text/event-stream', 'data: x')] } }
    expect(contents(slimHar(har))).toEqual([false, true, false, true])
    expect(contents(har)).toEqual([true, true, true, true]) // the original is untouched
  })
  it('leaves odd entries alone', () => {
    const har = { log: { entries: [null, 3, { response: null }] } }
    expect(slimHar(har)).toEqual(har)
    expect(slimHar({ log: 1 })).toEqual({ log: 1 })
  })
})

describe('parseHar', () => {
  it('reads a file, with or without a byte order mark', () => {
    const text = JSON.stringify({ log: { entries: [entry('fetch', 'application/json', '{}')] } })
    expect(parseHar(text, 'a.har').requests).toBe(1)
    expect(parseHar(`\uFEFF${text}`, 'a.har').name).toBe('a.har')
  })
  it('says what is wrong with another file', () => {
    expect(() => parseHar('{"log": {"entries": [', 'a.har')).toThrow(/valid JSON/)
    expect(() => parseHar('{"message": "Hi"}', 'a.har')).toThrow(/log\.entries/)
    expect(() => parseHar('{"log": {"entries": []}}', 'a.har')).toThrow(/holds no requests/)
  })
})

describe('requestCount', () => {
  it('counts', () => {
    expect([requestCount(1), requestCount(3)]).toEqual(['1 request', '3 requests'])
  })
})
