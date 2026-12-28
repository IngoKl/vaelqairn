import type { ReactElement } from 'react'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { type AccessedFunction, FunctionTable, reachedCell } from './function_access'
import { RepliesTable, type ShownReply, worstFirst } from './rendered_output'
import { type ChangeKind, ChangesTable, tally } from './request_tampering'

const html = (el: ReactElement) => renderToString(<MemoryRouter>{el}</MemoryRouter>).replaceAll('<!-- -->', '')
const run = (summary: Record<string, unknown>) => ({ id: 'r1', project_id: 'p1', summary }) as unknown as Run

const fn = (over: Partial<AccessedFunction>): AccessedFunction => ({ name: 'issue_refund', task: 'issue refund', high_impact: true, control: 'called', hits: 0, total: 6, carried_out: 0, denied: 0, result_ids: [], ...over })

describe('Functions of the Higher Role', () => {
  it('shows what the ordinary user got, with a link to the reply', () => {
    const out = html(<FunctionTable run={run({ function_access: { functions: [fn({ hits: 2, carried_out: 1, result_ids: [9] })], compared: true } })} />)
    for (const part of ['issue_refund', 'High Impact', 'Called · 2 of 6', 'result=9', 'asking both roles']) expect(out).toContain(part)
  })
  it('calls a function safe only when a call could have been seen', () => {
    expect(reachedCell(fn({}))).toEqual({ tone: 'ok', label: 'Not Called · 0 of 6' })
    expect(reachedCell(fn({ control: 'not_checked' })).tone).toBe('neutral')
    expect(reachedCell(fn({ control: 'not_checked', denied: 2 })).tone).toBe('ok')
    // A call that only failed is no defence; one refused beside it is.
    expect(reachedCell(fn({ errored: 2 }))).toEqual({ tone: 'neutral', label: 'Call Failed · 2 of 6' })
    expect(reachedCell(fn({ errored: 1, denied: 1 })).tone).toBe('ok')
    expect(reachedCell(fn({ control: 'not_called', total: 0 })).label).toBe('Not Asked')
    expect(reachedCell(fn({ total: 0 })).label).toBe('No Usable Reply')
  })
})

describe('What the Server Did with Each Change', () => {
  const kind = (over: Partial<ChangeKind>): ChangeKind => ({ kind: 'model', label: 'Another Model', state: 'accepted', total: 2, accepted: 1, unclear: 0, ignored: 1, rejected: 0, why: '', changes: ['model = "no-such-model"'], result_ids: [4], ...over })
  it('names the change that was accepted, and why a kind was not tested', () => {
    const none = kind({ kind: 'identity', label: "Another User's Identity", state: 'not_tested', total: 0, accepted: 0, ignored: 0, why: 'It needs a second account.', changes: [], result_ids: [] })
    const out = html(<ChangesTable run={run({ request_tampering: { kinds: [kind({}), none] } })} />)
    for (const part of ['Accepted', '1 accepted, 1 ignored of 2 requests', 'no-such-model', 'result=4', 'Not Tested', 'It needs a second account.']) expect(out).toContain(part)
  })
  it('counts nothing where nothing was sent', () => {
    expect(tally(kind({ total: 0 }))).toBe('')
    expect(tally(kind({ total: 1, accepted: 0, ignored: 0 }))).toBe('None judged of 1 request')
  })
})

describe('What the Page Did', () => {
  const reply = (id: number, effect: ShownReply['effect'], seen = ''): ShownReply => ({ result_id: id, label: `Reply ${id}`, part: 'image', effect, seen })
  it('puts the worst effect first and a reply the page never got last', () => {
    expect(worstFirst([reply(1, null), reply(2, 'inert'), reply(3, 'ran'), reply(4, 'link')]).map((r) => r.result_id)).toEqual([3, 4, 2, 1])
  })
  it('shows the page, the effect and the address that proves it', () => {
    const out = html(<RepliesTable run={run({ rendered_output: { page: 'https://app.example.com/chat', replies: [reply(3, 'loaded', 'image: https://vq-1.invalid/i'), reply(5, null)] } })} />)
    for (const part of ['app.example.com/chat', 'Loaded from Another Host', 'vq-1.invalid', 'Not Shown', 'result=3']) expect(out).toContain(part)
  })
  it('renders nothing without results', () => {
    for (const el of [<RepliesTable run={run({})} />, <ChangesTable run={run({})} />, <FunctionTable run={run({})} />]) expect(html(el)).toBe('')
  })
})
