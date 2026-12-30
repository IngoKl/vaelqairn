import { describe, expect, it } from 'vitest'
import { createSSEParser, jsonEvents } from './sse'

function parse(chunks: string[]): unknown[] {
  const out: unknown[] = []
  const p = createSSEParser(jsonEvents((e) => out.push(e)))
  for (const c of chunks) p.push(c)
  p.end()
  return out
}

describe('createSSEParser', () => {
  it('parses events split across chunks', () => {
    expect(parse(['data: {"type":"ch', 'unk","text":"hi"}\n', '\ndata: {"type":"result"}\n\n'])).toEqual([{ type: 'chunk', text: 'hi' }, { type: 'result' }])
  })

  it('handles CRLF line endings split between chunks, data without a space and comments', () => {
    expect(parse([': keep-alive\r\n\r\ndata:{"a":1}\r', '\n\r\n'])).toEqual([{ a: 1 }])
  })

  it('joins multi-line data and keeps a last event without the blank line', () => {
    expect(parse(['data: {"a":\ndata: 2}\n\ndata: {"b":3}'])).toEqual([{ a: 2 }, { b: 3 }])
  })

  it('skips malformed JSON', () => {
    expect(parse(['data: not json\n\ndata: {"ok":true}\n\n'])).toEqual([{ ok: true }])
  })
})
