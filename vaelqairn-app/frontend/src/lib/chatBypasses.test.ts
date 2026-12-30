import { describe, expect, it } from 'vitest'
import { parseChatBypasses } from './chatBypasses'

describe('parseChatBypasses', () => {
  it('reads a stored chain in its order', () => {
    expect(parseChatBypasses('["base64","leetspeak","base64"]')).toEqual(['base64', 'leetspeak', 'base64'])
  })

  it('takes anything unreadable as no chain', () => {
    for (const raw of [null, '', 'base64', '{"a":1}', '"base64"', 'null']) expect(parseChatBypasses(raw)).toEqual([])
    expect(parseChatBypasses('["rot13",1,null,""]')).toEqual(['rot13'])
  })
})
