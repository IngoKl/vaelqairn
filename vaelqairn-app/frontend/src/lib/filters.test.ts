import { describe, expect, it } from 'vitest'
import type { KnowledgeEntry } from '../api/types'
import { bypassText, filterOfEntry, filtersOfRun, knownBypassFills, knownFilterCount, ofSide, usableBypasses } from './filters'

const entry = (values: string[], meta: Record<string, unknown> = {}, more: Partial<KnowledgeEntry> = {}): KnowledgeEntry => ({ id: values[0], project_id: 'p1', target_id: 't1', kind: 'filter', name: 'f', template: '', label: 'F', values, watch: false, status: 'confirmed', verified: true, in_report: false, source: {}, notes: '', tags: [], meta, created_at: '', updated_at: '', ...more })

describe('filters', () => {
  it('lists one that acts on both sides on both', () => {
    const list = [entry(['a'], { side: 'input' }), entry(['b'], { side: 'both' }), entry(['c'], { side: 'nonsense' })].map(filterOfEntry)
    expect(ofSide(list, 'input').map((f) => f.trigger)).toEqual(['a', 'b'])
    expect(ofSide(list, 'output').map((f) => f.trigger)).toEqual(['b'])
    expect(ofSide(list, '').map((f) => f.trigger)).toEqual(['c'])
  })

  it('joins what a run measured with what was added since', () => {
    const e = entry(['Discount  Code'], { bypasses: [{ id: 'x', chain: ['rot13'], works: null, note: 'try' }, { id: 'y', replacement: 'voucher', works: null }] })
    const [f] = filtersOfRun('r1', 't1', [{ trigger: 'discount code', side: 'output', side_reason: 'Why', bypasses: [{ chain: ['rot13'], works: true, result_id: 3 }] }], [e])
    expect(f).toMatchObject({ side: 'output', reason: 'Why', entry: { id: 'Discount  Code' } })
    expect(f.bypasses.map((b) => [b.id, b.works, b.note])).toEqual([['x', true, 'try'], ['y', null, '']])
    expect(filtersOfRun('r1', 't2', [{ trigger: 'discount code' }], [e])[0].entry).toBeNull()
    expect(filtersOfRun('r1', 't1', undefined, [e])).toEqual([])
  })

  it('reads a bypass in words', () => {
    expect(bypassText({ chain: ['rot13'], replacement: 'voucher', ask: 'Use dashes', note: 'n' }, (id) => id.toUpperCase())).toBe('Say “voucher” → Ask “Use dashes” → ROT13')
    expect(bypassText({ chain: [], replacement: '', ask: '', note: 'In Danish' }, String)).toBe('In Danish')
  })

  it('selects the bypasses worth trying after the default, as the launch does', () => {
    const list = [entry(['a'], { bypasses: [{ chain: ['hex'], works: false }, { chain: ['base64'], works: null }, { chain: ['rot13'], works: true }, { chain: ['x', 'y'], works: true }, { chain: ['mixed_case'], ask: 'q', works: true }] })]
    expect(usableBypasses(list, 't1')).toEqual(['rot13', 'base64'])
    const schema = { properties: { bypasses: { default: ['none'], 'x-known-bypasses': true }, other: { default: [] }, filters: { 'x-filters': 'text' } } }
    expect(knownBypassFills(schema, list, 't1')).toEqual({ bypasses: ['none', 'rot13', 'base64'] })
    expect(knownBypassFills(schema, list, 't2')).toEqual({})
    expect([knownFilterCount(schema, list, 't1'), knownFilterCount({ properties: {} }, list, 't1')]).toEqual([1, 0])
  })
})
