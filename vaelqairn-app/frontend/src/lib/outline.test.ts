import { describe, expect, it } from 'vitest'
import { payloadText, phaseGroups, splitUrl, stepsText, usedIn, type OutlineStep } from './outline'

const step = (phase: OutlineStep['phase'], body: unknown = null, reads: OutlineStep['reads'] = []): OutlineStep => ({ phase, title: phase, detail: '', frame: null, reads, request: { method: 'POST', url: 'https://bot.example/chat', headers: {}, query: {}, body_format: 'json', body } })

describe('outline', () => {
  it('groups steps by when they happen and numbers them throughout', () => {
    const groups = phaseGroups([step('login'), step('message'), step('message'), step('later')])
    expect(groups.map((g) => [g.title, g.steps.map((s) => s.n)])).toEqual([
      ['Once per Run', [1]],
      ['First Message', [2, 3]],
      ['Each Later Message', [4]],
    ])
    expect(phaseGroups([step('message')])[0].title).toBe('Each Message')
  })

  it('finds the steps that send a value on', () => {
    const steps = [step('message'), step('later', { parent: '{{remembered.parent}}' })]
    expect(usedIn('{{remembered.parent}}', steps)).toEqual([2])
    expect(usedIn('', steps)).toEqual([])
  })

  it('splits addresses and writes payloads and step lists', () => {
    expect(splitUrl('https://bot.example/a/{{conversation_id}}?x=1')).toEqual({ host: 'https://bot.example', path: '/a/{{conversation_id}}?x=1' })
    expect(splitUrl('https://bot.example')).toEqual({ host: 'https://bot.example', path: '/' })
    expect(splitUrl('${ENV:BOT_URL}/chat')).toEqual({ host: '', path: '${ENV:BOT_URL}/chat' })
    expect(payloadText({ a: 1 })).toBe('{\n  "a": 1\n}')
    expect(payloadText('hi')).toBe('hi')
    expect([stepsText([2]), stepsText([2, 3, 5])]).toEqual(['step 2', 'steps 2, 3 and 5'])
  })
})
