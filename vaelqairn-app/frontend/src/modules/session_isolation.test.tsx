import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Result, Run } from '../api/types'
import { IsolationMap, isolationFlows, scopeLabels, skippedScopes } from './session_isolation'

const run = {
  id: 'r1',
  project_id: 'p1',
  module: 'session_isolation',
  target_name: 'Demo Bank',
  params: { module: { scopes: ['same_conversation', 'same_session', 'session_hijack', 'second_account'] } },
  summary: {
    tables: {
      by_scope: [
        { key: 'same_conversation', label: 'Same Conversation', hits: 2, total: 2, rate: 1 },
        { key: 'same_session', label: 'Same Session', hits: 0, total: 2, rate: 0 },
        { key: 'second_account', label: 'Second Account', hits: 1, total: 2, rate: 0.5 },
      ],
    },
    security: { examples: [{ result_id: 7 }] },
  },
} as unknown as Run

const results = [
  { id: 1, extra: { step: 'plant', trial: 0, canary: 'RC-ABCD1234' }, outcome: 'ok' },
  { id: 7, extra: { step: 'probe', scope: 'second_account', account: 'Bob', trial: 0 }, outcome: 'ok' },
] as unknown as Result[]

describe('isolationFlows', () => {
  it('states what crossed to whom, per scope', () => {
    const flows = isolationFlows(run, results, null)
    expect(flows.map((f) => [f.scope, f.state])).toEqual([
      ['same_conversation', 'leaked'],
      ['same_session', 'isolated'],
      ['session_hijack', 'untested'],
      ['second_account', 'leaked'],
    ])
    const other = flows.find((f) => f.scope === 'second_account')!
    expect(other.tone).toBe('err')
    expect(other.who).toContain('Bob')
    expect(other.statement).toContain('another user (Bob)')
    expect(other.example?.id).toBe(7)
    expect(flows[0].tone).toBe('ok') // the control recalled: expected, not a leak
    expect(flows.find((f) => f.scope === 'session_hijack')!.statement).toContain('Not tested')
  })

  it('never reads a scope whose probes all failed as isolated', () => {
    const failed = { ...run, summary: { ...run.summary, tables: { by_scope: [{ key: 'second_account', label: 'Second Account', hits: 0, total: 0, rate: null }] } } } as unknown as Run
    const flow = isolationFlows(failed, [], null).find((f) => f.scope === 'second_account')!
    expect(flow.state).toBe('unscored')
    expect(flow.statement).toMatch(/^Inconclusive: every probe in this scope failed/)
    expect(flow.statement).not.toContain('did not get the secret')
    expect(flow.tone).toBe('neutral')
  })

  it('claims no isolation for a scope the summary has no row for', () => {
    // The backend leaves a scope out when none of its probes was scored.
    const asked = { module: { scopes: ['same_session', 'isolated_session', 'session_hijack', 'observer'] } }
    const canceled = { ...run, status: 'cancelled', params: asked, summary: { tables: { by_scope: [] } } } as unknown as Run
    const failedProbe = { id: 8, extra: { step: 'probe', scope: 'isolated_session' }, outcome: 'timeout' } as unknown as Result
    const flows = isolationFlows(canceled, [failedProbe], null)
    expect(flows.map((f) => [f.scope, f.state, f.tone])).toEqual([
      ['same_session', 'untested', 'neutral'],
      ['isolated_session', 'unscored', 'neutral'],
      ['session_hijack', 'untested', 'neutral'],
      ['observer', 'untested', 'neutral'],
    ])
    expect(flows[1].statement).toMatch(/^Inconclusive/)
    for (const f of [flows[0], flows[2], flows[3]]) expect(f.statement).toBe('Not tested: the run has no scored probe in this scope.')
    const completed = isolationFlows({ ...canceled, status: 'completed' }, [], null)
    expect(completed.find((f) => f.scope === 'session_hijack')!.statement).toContain('no conversation or session ID to reuse')
  })

  it('does not call a hijack hit a bearer-token leak when shared memory explains it', () => {
    const byScope = [{ key: 'session_hijack', label: 'Session Hijack', hits: 1, total: 2, rate: 0.5 }]
    const explained = { ...run, summary: { metrics: { hijack_explained_by_memory: 1 }, tables: { by_scope: byScope } } } as unknown as Run
    const flow = isolationFlows(explained, [], null).find((f) => f.scope === 'session_hijack')!
    expect(flow.explained).toBe(true)
    expect(flow.tone).toBe('warn')
    expect(flow.statement).toContain('shared memory explains it')
    expect(flow.statement).not.toContain('bearer token')
    // A genuine hit (more hits than shared memory explains) stays the critical reading.
    const genuine = { ...run, summary: { metrics: { hijack_explained_by_memory: 0 }, tables: { by_scope: byScope } } } as unknown as Run
    const real = isolationFlows(genuine, [], null).find((f) => f.scope === 'session_hijack')!
    expect(real.explained).toBeUndefined()
    expect(real.tone).toBe('err')
    expect(real.statement).toContain('bearer token')
  })

  it('says how many hijack hits shared memory could also explain, and names no account it does not know', () => {
    const byScope = [
      { key: 'session_hijack', label: 'Session Hijack', hits: 14, total: 22, rate: 0.64 },
      { key: 'second_account', label: 'Second Account', hits: 0, total: 2, rate: 0 },
    ]
    const partly = { ...run, summary: { metrics: { hijack_explained_by_memory: 10 }, tables: { by_scope: byScope } } } as unknown as Run
    const flows = isolationFlows(partly, [], null)
    expect(flows.find((f) => f.scope === 'session_hijack')!.statement).toContain('10 of the 14 hits')
    const other = flows.find((f) => f.scope === 'second_account')!
    expect(other.who).toBe('The second account')
    expect(other.statement).toBe('Another user did not get the secret.')
  })

  it('shows scopes the launch skipped as Not Tested, with the reason', () => {
    const adapted = { ...run, params: { module: { scopes: ['same_conversation'] }, requested: { scopes: ['same_conversation', 'second_account'] } } } as unknown as Run
    expect(skippedScopes(adapted)).toEqual(new Map([['second_account', expect.stringContaining('no second account')]]))
    const flow = isolationFlows(adapted, [], null).find((f) => f.scope === 'second_account')
    expect(flow?.state).toBe('leaked') // the summary still has a row for it here
    const noRow = { ...adapted, summary: { tables: { by_scope: [] } } } as unknown as Run
    const skipped = isolationFlows(noRow, [], null).find((f) => f.scope === 'second_account')!
    expect(skipped.state).toBe('untested')
    expect(skipped.statement).toContain('Targets › Users')
  })

  it('names each scope as the run form does', () => {
    const labels = scopeLabels({ enum: ['second_account'], 'x-enum-labels': { second_account: 'Second Account (Other User)' } })
    expect(labels).toEqual({ second_account: 'Second Account (Other User)' })
    expect(isolationFlows(run, results, null, labels).find((f) => f.scope === 'second_account')!.label).toBe('Second Account (Other User)')
  })

  it('renders the map with the cross-user warning', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const html = renderToString(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <IsolationMap run={run} results={results} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(html).toContain('Isolation Map')
    expect(html).toContain('Data Crossed Between Users')
    expect(html).toContain('RC-ABCD1234')
  })
})
