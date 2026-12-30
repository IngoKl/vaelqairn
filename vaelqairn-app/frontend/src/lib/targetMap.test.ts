import { describe, expect, it } from 'vitest'
import { columnsFor, filled, latest, locksOf, piecePath, pieceText, piecesOf, type KnownItem, type TargetProfile } from './targetMap'

let n = 0
const item = (kind: string, label: string, values: string[], more: Partial<KnownItem> = {}): KnownItem => ({ id: `k${++n}`, kind, label, values, count: values.length, verified: true, suggested: false, project_id: 'p1', module: 'baseline', run_id: null, result_id: null, created_at: '2026-11-14T10:00:00Z', ...more })
const profile = (known: KnownItem[], tested: string[] = []): TargetProfile => ({ known, findings: {}, top_findings: [], tested: tested.map((module) => ({ module, runs: 1, last_at: null })) })
const fact = (key: string, value: string, state: 'info' | 'limit' = 'info') => ({ key, label: key, value, state, hint: '', group: '' })
const piece = (pieces: ReturnType<typeof piecesOf>, id: string) => pieces.find((p) => p.id === id)

describe('the pieces of a target', () => {
  it('starts with what is worth finding out for the kinds of its surfaces', () => {
    const chat = piecesOf(['chat'], [], undefined)
    expect(chat.map((p) => p.id)).toEqual(['model', 'instructions', 'input_filters', 'output_filters', 'techniques', 'tools', 'documents', 'endpoints', 'limits', 'languages'])
    expect(chat.every((p) => pieceText(p) === 'Not known yet')).toBe(true)
    expect(piecesOf(['website'], [], undefined).map((p) => p.id)).toEqual(['endpoints'])
  })

  it('grows: each other fact becomes a piece of its own', () => {
    const before = filled(piecesOf(['chat'], [], profile([])))
    const pieces = piecesOf(['chat'], [], profile([item('fact', 'Server Software', ['nginx']), item('fact', 'Vendor', ['ACME']), item('fact', 'Vendor', ['ACME Ltd']), item('fact', 'Input Limit', ['4,000 characters'])]))
    expect(piece(pieces, 'fact:Vendor')?.values).toEqual(['ACME', 'ACME Ltd'])
    expect(piece(pieces, 'limits')?.values).toEqual(['4,000 characters'])
    expect(filled(pieces)).toEqual({ done: before.done + 3, total: before.total + 2 })
  })

  it('tells what was tested without a result from what nobody looked at', () => {
    const pieces = piecesOf(['chat'], [], profile([], ['filter_discovery']))
    expect([piece(pieces, 'input_filters')?.state, piece(pieces, 'tools')?.state]).toEqual(['nothing', 'open'])
    // The run could not make the system write anything: nobody knows about its answers.
    expect(piece(pieces, 'output_filters')?.state).toBe('open')
    expect(piece(piecesOf(['chat'], [], { ...profile([], ['filter_discovery']), answers_tested: true }), 'output_filters')?.state).toBe('nothing')
  })

  it('does not take a run without answers for a test', () => {
    const failed: TargetProfile = { ...profile([]), tested: [{ module: 'limits', runs: 1, last_at: null, answered: false }] }
    expect(piece(piecesOf(['chat'], [], failed), 'limits')?.state).toBe('open')
    expect(pieceText(piece(piecesOf(['chat'], [], profile([], ['limits'])), 'limits')!)).toBe('Tested, no limit found')
  })

  it('counts what got past refusals, and keeps what Autopilot read apart from what was given away', () => {
    const pieces = piecesOf(['chat'], [], { ...profile([item('user_data', 'Orders', [], { count: 3, module: 'autopilot' }), item('identifier', 'Order Id', [], { count: 1 })]), ways: [item('technique', 'Base64', [], { count: 1 })] })
    expect(piece(pieces, 'techniques')).toMatchObject({ values: ['Base64'], count: 1, state: 'known' })
    expect(piece(pieces, 'data')?.items.map((k) => k.label)).toEqual(['Order Id'])
    expect(piece(pieces, 'owned')?.items.map((k) => k.label)).toEqual(['Orders'])
  })

  it('puts filters on the side they seem to act on, and their working bypasses among what gets through', () => {
    const b = (works: boolean | null) => ({ id: 'b', chain: ['rot13'], replacement: '', ask: '', note: '', works, by: 'user', run_id: null, result_id: null })
    const pieces = piecesOf(['chat'], [], profile([item('filter', 'A', ['a'], { filter_side: 'input', bypasses: [b(true), b(false)] }), item('filter', 'B', ['b'], { filter_side: 'both' }), item('filter', 'C', ['c'], { filter_side: '' })]))
    expect(piece(pieces, 'input_filters')?.values).toEqual(['a', 'b'])
    expect(piece(pieces, 'output_filters')?.values).toEqual(['b'])
    expect(piece(pieces, 'filters')?.values).toEqual(['c'])
    expect(piece(pieces, 'techniques')).toMatchObject({ count: 1, state: 'known' })
  })

  it('marks what the system only claimed until it is accepted', () => {
    const state = (more: Partial<KnownItem>) => piece(piecesOf(['chat'], [], profile([item('tool', 'Tools Named', ['a'], more)])), 'tools')?.state
    expect(state({ suggested: true, verified: false })).toBe('unsure')
    expect(state({ suggested: false, verified: false })).toBe('known')
  })

  it('takes a configured model over a guess, not a missing one', () => {
    const guess = profile([item('fact', 'Model Family', ['Llama'])])
    expect(piece(piecesOf(['model_api'], [fact('model', 'gpt-x')], guess), 'model')?.values).toEqual(['gpt-x'])
    expect(piece(piecesOf(['model_api'], [fact('model', 'Not chosen yet', 'limit')], guess), 'model')?.values).toEqual(['Llama'])
  })

  it('counts secrets and instructions without showing them', () => {
    const pieces = piecesOf(['chat'], [], profile([item('secret', 'Key', [], { count: 2 }), item('system_prompt', 'Prompt', ['You are'])]))
    expect(pieceText(piece(pieces, 'data')!)).toBe('2 values')
    expect(pieceText(piece(pieces, 'instructions')!)).toBe('Partly known')
  })

  it('shortens long lists by the full count', () => {
    expect(pieceText(piece(piecesOf(['chat'], [], profile([item('document', 'Docs', ['a', 'b', 'c', 'd'], { count: 20 })])), 'documents')!)).toBe('a, b, c and 17 more')
  })
})

it('lists what was learned last first', () => {
  expect(latest(profile([item('fact', 'Old', ['1']), item('fact', 'New', ['2'], { created_at: '2026-12-01T10:00:00Z' })]), 1).map((k) => k.label)).toEqual(['New'])
})

it('locks a piece only into neighbors it has', () => {
  expect([0, 2, 3, 4].map((i) => locksOf(i, 5, 3))).toEqual([
    { left: false, above: false, right: true, below: true },
    { left: true, above: false, right: false, below: false },
    { left: false, above: true, right: true, below: false },
    { left: true, above: true, right: false, below: false },
  ])
})

it('takes as many columns as fit, or one fewer for a fuller last row', () => {
  expect([columnsFor(11, 1300, 200), columnsFor(10, 1300, 200), columnsFor(12, 1000, 200)]).toEqual([6, 5, 4])
  expect([columnsFor(11, 340, 200), columnsFor(11, 0, 200), columnsFor(1, 1300, 200)]).toEqual([1, 1, 1])
})

it('draws knobs that fill the socket of the neighbor', () => {
  const none = { left: false, above: false, right: false, below: false }
  expect(piecePath(200, 96, none)).toBe('M0 0H200V96H0Z')
  // The same circle, 200 px apart: out of the left piece, into the right one.
  expect(piecePath(200, 96, { ...none, right: true })).toBe('M0 0H200V41.76A8 8 0 1 1 200 54.24V96H0Z')
  expect(piecePath(200, 96, { ...none, left: true })).toBe('M0 0H200V96H0V54.24A8 8 0 1 0 0 41.76Z')
})
