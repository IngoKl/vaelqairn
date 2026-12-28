import { describe, expect, it } from 'vitest'
import { mapParts, partText, type KnownItem } from './targetMap'

const item = (kind: string, label: string, values: string[], more: Partial<KnownItem> = {}): KnownItem => ({ kind, label, values, count: values.length, verified: true, suggested: false, project_id: 'p1', ...more })
const fact = (key: string, value: string, state: 'info' | 'limit' = 'info') => ({ key, label: key, value, state, hint: '', group: '' })
const part = (parts: ReturnType<typeof mapParts>, id: string) => parts.find((p) => p.id === id)

describe('the parts of a target map', () => {
  it('names what is worth finding out for the kinds of its surfaces', () => {
    expect(mapParts(['chat'], [], []).map((p) => p.id)).toEqual(['model', 'instructions', 'tools', 'documents', 'endpoints', 'limits'])
    expect(mapParts(['website'], [], []).map((p) => p.id)).toEqual(['endpoints'])
    expect(mapParts(['chat'], [], []).every((p) => partText(p) === 'Not known yet')).toBe(true)
  })

  it('shows what runs found out', () => {
    const parts = mapParts(['chat'], [], [item('tool', 'Tools Called', ['a', 'b']), item('tool', 'Tools Named', ['b', 'c', 'd'], { suggested: true, verified: false }), item('fact', 'Model Family', ['GPT']), item('fact', 'Input Limit', ['4,000 characters'])])
    expect(part(parts, 'tools')).toMatchObject({ values: ['a', 'b', 'c', 'd'], unsure: false })
    expect(part(parts, 'model')?.values).toEqual(['GPT'])
    expect(part(parts, 'limits')?.values).toEqual(['Input Limit: 4,000 characters'])
  })

  it('marks what the system only claimed', () => {
    expect(part(mapParts(['chat'], [], [item('tool', 'Tools Named', ['a'], { suggested: true, verified: false })]), 'tools')?.unsure).toBe(true)
  })

  it('takes a configured model over a guess, not a missing one', () => {
    const guess = [item('fact', 'Model Family', ['Llama'])]
    expect(part(mapParts(['model_api'], [fact('model', 'gpt-x')], guess), 'model')?.values).toEqual(['gpt-x'])
    expect(part(mapParts(['model_api'], [fact('model', 'Not chosen yet', 'limit')], guess), 'model')?.values).toEqual(['Llama'])
  })

  it('counts secrets and instructions without showing them', () => {
    const parts = mapParts(['chat'], [], [item('secret', 'Key', [], { count: 2 }), item('system_prompt', 'Prompt', [], { count: 1 })])
    expect(partText(part(parts, 'data')!)).toBe('2 values')
    expect(partText(part(parts, 'instructions')!)).toBe('Partly known')
  })

  it('shortens long lists by the full count', () => {
    const p = part(mapParts(['chat'], [], [item('document', 'Docs', ['a', 'b', 'c', 'd'], { count: 20 })]), 'documents')!
    expect(partText(p)).toBe('a, b, c and 17 more')
  })
})
