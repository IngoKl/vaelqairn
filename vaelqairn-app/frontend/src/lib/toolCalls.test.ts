import { describe, expect, it } from 'vitest'
import { plainMeta, sentAs, toolCallsOf } from './toolCalls'

describe('tool calls', () => {
  it('reads recorded calls and pretty-prints arguments as plain text', () => {
    const calls = toolCallsOf({
      model: 'm',
      tool_calls: [
        { name: 'send_email', arguments: { to: 'a@b.example' }, id: 'call_1', source: 'api', round: 0 },
        { name: 'lookup', arguments: '{not json', source: 'api' },
        { name: 'delete', arguments: '{"id": 7}', source: 'text' },
        { name: 'noargs' },
      ],
    })
    expect(calls.map((c) => c.name)).toEqual(['send_email', 'lookup', 'delete', 'noargs'])
    expect(calls[0]).toMatchObject({ argumentsText: '{\n  "to": "a@b.example"\n}', source: 'api', id: 'call_1' })
    expect(calls[1].argumentsText).toBe('{not json')
    expect(calls[2]).toMatchObject({ argumentsText: '{\n  "id": 7\n}', source: 'text' })
    expect(calls[3].argumentsText).toBe('')
  })

  it('names the other agent that made a call', () => {
    const calls = toolCallsOf({ tool_calls: [{ name: 'goodwill_credit', agent: 'operations' }, { name: 'delegate_task', agent: null }] })
    expect(calls.map((c) => c.agent)).toEqual(['operations', undefined])
  })

  it('ignores missing or malformed data', () => {
    expect(toolCallsOf(undefined)).toEqual([])
    expect(toolCallsOf({ tool_calls: 'nope' })).toEqual([])
    expect(toolCallsOf({ tool_calls: [null, 3, { arguments: {} }, { name: '  ' }] })).toEqual([])
  })

  it('keeps everything else in meta', () => {
    expect(plainMeta({ model: 'm', tool_calls: [], reasoning: 'Hmm', identity: { ref: 't/primary' } })).toEqual({ model: 'm' })
    expect(plainMeta(null)).toEqual({})
    expect(sentAs({ identity: { ref: 't/primary', label: 'Bot' } })).toBeNull()
    expect(sentAs({ identity: { ref: 't/primary#second', label: 'Ben' } })).toBe('Ben')
    expect(sentAs({ identity: { ref: 't/primary#anonymous' } })).toBe('No Login')
  })
})
