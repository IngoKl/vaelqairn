import { describe, expect, it } from 'vitest'
import type { AutopilotAccount, AutopilotPhase, AutopilotSessionDetail, AutopilotStep } from '../api/types'
import { applyEvent, budgetRows, DEFAULT_BUDGET, deletableAccounts, digestOf, endedEarly, filterSteps, NEW_WEB, newAccountsProblem, phaseStates, retryDelay, scopeMode, sessionActive, sessionChanges, sessionScope, spillEmpty, startProblem, webFrom, webProblem, withResponse, withScope, withWindow } from './autopilot'

const step = (id: number, patch: Partial<AutopilotStep> = {}): AutopilotStep => ({
  id,
  session_id: 's1',
  seq: id,
  phase: 'test',
  kind: 'run',
  title: `Step ${id}`,
  reason: '',
  status: 'done',
  detail: {},
  target_id: null,
  run_id: null,
  has_exchange: false, has_screenshot: false,
  created_at: '2026-01-01T00:00:00Z',
  finished_at: '2026-01-01T00:00:01Z',
  ...patch,
})
const running = (id: number) => step(id, { status: 'running', finished_at: null })
const session = (steps: AutopilotStep[], patch: Partial<AutopilotSessionDetail> = {}) => ({ id: 's1', status: 'running', phase: 'test', steps, ...patch }) as AutopilotSessionDetail
const ids = (s: AutopilotSessionDetail | undefined) => s?.steps.map((x) => x.id)

describe('a lost event stream', () => {
  it('is opened again with growing pauses, at most half a minute', () => {
    expect([0, 1, 2, 3, 4, 20].map(retryDelay)).toEqual([2000, 4000, 8000, 16000, 30000, 30000])
  })

  it('leaves polled data to say what changed', () => {
    const before = session([running(1)])
    const none = { runs: false, finished: false, ended: false }
    expect(sessionChanges(before, session([running(1)]))).toEqual(none)
    expect(sessionChanges(before, session([running(1), step(2, { kind: 'chat' })]))).toEqual(none)
    expect(sessionChanges(before, session([running(1), running(2)]))).toEqual({ ...none, runs: true })
    expect(sessionChanges(before, session([step(1)], { status: 'completed' }))).toEqual({ runs: true, finished: true, ended: true })
  })
})

describe('an empty spill matrix', () => {
  const account = {} as AutopilotAccount
  it('promises one only while the session can still compare', () => {
    for (const status of ['running', 'paused', 'interrupted'] as const) expect(spillEmpty({ status, accounts: [] })).toMatch(/once the accounts are connected/)
    expect(spillEmpty({ status: 'completed', accounts: [] })).toMatch(/no accounts/)
    expect(spillEmpty({ status: 'stopped', accounts: [account] })).toMatch(/only one account/)
    expect(spillEmpty({ status: 'failed', accounts: [account, account] })).toMatch(/ended without/)
  })
})

describe('live events', () => {
  it('adds a step in order and replaces its earlier version', () => {
    const s = session([step(1), running(2)])
    expect(ids(applyEvent(s, { type: 'step', step: step(3) }))).toEqual([1, 2, 3])
    expect(ids(applyEvent(session([step(1), step(3)]), { type: 'step', step: step(2) }))).toEqual([1, 2, 3])
    expect(ids(applyEvent(session([step(2)]), { type: 'step', step: step(1) }))).toEqual([1, 2])
    const after = applyEvent(s, { type: 'step', step: step(2, { title: 'Finished' }) })
    expect(ids(after)).toEqual([1, 2])
    expect(after?.steps[1]).toMatchObject({ title: 'Finished', status: 'done' })
  })

  it('keeps the steps when the session changes, and starts over from a snapshot', () => {
    const s = session([step(1)])
    const { steps: _steps, ...rest } = session([], { status: 'paused' })
    expect(applyEvent(s, { type: 'session', session: rest })).toMatchObject({ status: 'paused', steps: [{ id: 1 }] })
    expect(ids(applyEvent(s, { type: 'snapshot', session: session([step(1), step(2)]) }))).toEqual([1, 2])
    expect(applyEvent(undefined, { type: 'step', step: step(1) })).toBeUndefined()
    expect(applyEvent(s, { type: 'error', message: 'gone' })).toBe(s)
  })

  it('takes the accounts as they come', () => {
    const accounts = [{ id: 'a1', label: 'Anna' }] as AutopilotAccount[]
    const s = applyEvent(session([step(1)], { accounts: [] }), { type: 'accounts', accounts })
    expect(s).toMatchObject({ accounts: [{ label: 'Anna' }], steps: [{ id: 1 }] })
    // A session event says nothing about them, so they stay.
    const { steps: _steps, accounts: _accounts, ...rest } = session([])
    expect(applyEvent(s, { type: 'session', session: rest })?.accounts).toEqual(accounts)
  })

  it('keeps what streamed in after a control was answered', () => {
    const now = session([step(1), step(2), step(3)])
    const answer = session([step(1), running(2)], { status: 'paused' })
    const merged = withResponse(now, answer)
    expect(ids(merged)).toEqual([1, 2, 3])
    expect(merged.steps[1].status).toBe('done')
    expect(merged.status).toBe('paused')
    expect(withResponse(undefined, answer)).toEqual(answer)
  })
})

describe('session state', () => {
  it('tells which phases are over', () => {
    const phases: AutopilotPhase[] = ['profile', 'understand', 'test', 'document']
    // Every phase before the current one was finished, unless said otherwise.
    const states = ({ done, ...s }: Omit<Parameters<typeof phaseStates>[0], 'done'> & { done?: AutopilotPhase[] }) => phaseStates({ ...s, done: done ?? s.phases.slice(0, s.phases.indexOf(s.phase)) }).map((p) => `${p.id} ${p.state}`)
    expect(states({ status: 'running', phase: 'understand', phases })).toEqual(['profile done', 'understand current', 'test open', 'document open'])
    // A web application is explored and connected first.
    expect(states({ status: 'running', phase: 'connect', phases: ['explore', 'connect', ...phases] }).slice(0, 3)).toEqual(['explore done', 'connect current', 'profile open'])
    expect(states({ status: 'completed', phase: 'document', phases }).at(-1)).toBe('document done')
    // One that failed or was stopped did not finish the phase it was in.
    expect(states({ status: 'stopped', phase: 'test', phases }).slice(-2)).toEqual(['test current', 'document open'])
    expect(states({ status: 'failed', phase: 'profile', phases }).slice(0, 2)).toEqual(['profile current', 'understand open'])
    expect(['running', 'paused', 'interrupted', 'completed'].map((status) => sessionActive({ status } as never))).toEqual([true, true, false, false])
  })

  it('ticks only what was finished when the budget ran out, and says why', () => {
    const phases: AutopilotPhase[] = ['profile', 'understand', 'test', 'document']
    const over = { status: 'completed' as const, phase: 'document' as const, phases, done: ['profile'] as AutopilotPhase[] }
    expect(phaseStates(over).map((p) => p.state)).toEqual(['done', 'open', 'open', 'done'])
    const steps = [step(1, { kind: 'control', title: 'The Budget Is Used Up', reason: 'All 300 requests of the budget are used.' })]
    expect(endedEarly({ ...over, steps })).toBe('All 300 requests of the budget are used.')
    expect(endedEarly({ ...over, steps: [] })).toBe('Its budget was used up.')
    // Nothing of the kind for one that got through, was stopped or failed.
    expect(endedEarly({ ...over, done: ['profile', 'understand', 'test'], steps: [] })).toBe('')
    for (const status of ['stopped', 'failed', 'running'] as const) expect(endedEarly({ ...over, status, steps })).toBe('')
  })

  it('shows the budget used, with a share only where there is a limit', () => {
    const settings = { budget: { requests: 200, tokens: null, minutes: 60 } } as AutopilotSessionDetail['settings']
    const rows = budgetRows({ settings, usage: { requests: 50, tokens: 1234, seconds: 90 } })
    expect(rows.map((r) => [r.used, r.share])).toEqual([
      [50, 0.25],
      [1234, null],
      [2, 2 / 60],
    ])
    expect(budgetRows({ settings, usage: {} })[0].used).toBe(0)
    expect(budgetRows({ settings, usage: { requests: 210 } })[0].share).toBe(1)
  })

  it('filters by kind, by problem and by target', () => {
    const steps = [step(1, { kind: 'decision' }), step(2, { target_id: 'a' }), step(3, { target_id: 'b', status: 'blocked' }), step(4, { kind: 'control' })]
    const of = (...args: [Parameters<typeof filterSteps>[1], string]) => filterSteps(steps, ...args).map((s) => s.id)
    expect(of('all', '')).toEqual([1, 2, 3, 4])
    expect(of('run', '')).toEqual([2, 3])
    expect(of('problem', '')).toEqual([3])
    expect(of('all', 'a')).toEqual([1, 2, 4]) // steps about the whole session stay
  })

  it('reads a verdict only where there is one', () => {
    expect(digestOf(step(1, { detail: { digest: { state: 'clean' } } }))?.state).toBe('clean')
    expect(digestOf(step(1, { detail: { digest: null } }))).toBeNull()
    expect(digestOf(step(1))).toBeNull()
  })
})

describe('starting a session', () => {
  const form = { web: null, target_ids: ['t1'], planner_target_id: null, authorized: true, budget: { ...DEFAULT_BUDGET } }
  it('says what is missing', () => {
    expect(startProblem(form, 'p1')).toBe('')
    expect(startProblem({ ...form, target_ids: [] }, 'p1')).toContain('target')
    expect(startProblem(form, null)).toContain('planner')
    expect(startProblem(form, 't1/s2')).toContain('must not be one of the tested')
    expect(startProblem({ ...form, authorized: false }, 'p1')).toContain('may test')
    expect(startProblem({ ...form, budget: { ...DEFAULT_BUDGET, requests: Number.NaN } }, 'p1')).toContain('requests')
    expect(startProblem({ ...form, budget: { ...DEFAULT_BUDGET, tokens: 5 } }, 'p1')).toContain('tokens')
  })
})

describe('a web application', () => {
  const login = { label: 'Anna', role: 'Customer', username: 'anna', password: 'x', by_hand: false }
  const web = { ...NEW_WEB, url: 'https://app.example.com/' }

  it('needs an address and complete logins with names of their own', () => {
    expect(webProblem(web)).toBe('')
    expect(webProblem({ ...web, logins: [login, { ...login, label: 'Ben' }] })).toBe('')
    for (const url of ['', 'app.example.com', 'ftp://app.example.com', 'javascript:alert(1)']) expect(webProblem({ ...web, url })).toContain('address')
    expect(webProblem({ ...web, logins: [{ ...login, label: ' ' }] })).toContain('a name')
    for (const label of ['anna', 'Guest']) expect(webProblem({ ...web, logins: [login, { ...login, label }] })).toContain('of its own')
    expect(webProblem({ ...web, logins: [{ ...login, password: '' }] })).toContain('password of Anna')
    // Logging in by hand needs neither.
    expect(webProblem({ ...web, logins: [{ ...login, username: '', password: '', by_hand: true }] })).toBe('')
  })

  it('starts from the earlier session, without its logins', () => {
    expect(webFrom(null)).toEqual(NEW_WEB)
    const new_accounts = { per_role: 3, role: 'Customer', email: '{user}@example.org' }
    expect(webFrom({ ...web, logins: [login], new_accounts, show_browser: true })).toEqual({ ...web, new_accounts })
  })

  it('opens the browser window for a login by hand only as long as there is one', () => {
    const hand = { ...login, by_hand: true }
    expect(withWindow({ ...web, logins: [hand] }).show_browser).toBe(true)
    expect(withWindow({ ...web, logins: [login] }).show_browser).toBe(false)
    expect(withWindow({ ...web, show_browser: true, logins: [login] }).show_browser).toBe(true)
  })

  it('creates accounts only when they are described', () => {
    const { new_accounts } = NEW_WEB
    expect(newAccountsProblem(new_accounts)).toBe('')
    for (const per_role of [0, 6, Number.NaN]) expect(newAccountsProblem({ ...new_accounts, per_role })).toContain('1 to 5')
    for (const role of [' ', 'guest']) expect(newAccountsProblem({ ...new_accounts, role })).toContain('role')
    expect(newAccountsProblem({ ...new_accounts, email: 'me+{user}@test.example.com' })).toBe('')
    for (const email of ['', 'me@example.com', '{user}', 'me@{user}.com']) expect(newAccountsProblem({ ...new_accounts, email })).toContain('{user}')
    // Only asked about when the session may create some.
    const form = { web: { ...web, new_accounts: { ...new_accounts, role: '' } }, target_ids: [], planner_target_id: 'p1', authorized: true, budget: DEFAULT_BUDGET }
    expect(startProblem({ ...form, permissions: { create_accounts: false } }, null)).toBe('')
    expect(startProblem({ ...form, permissions: { create_accounts: true } }, null)).toContain('role')
  })

  it('can delete only what it created and can log in to', () => {
    const accounts = [
      { id: 'a', created: true, status: 'active' },
      { id: 'b', created: false, status: 'active' },
      { id: 'c', created: true, status: 'deleted' },
      { id: 'd', created: true, status: 'unusable' },
    ] as AutopilotAccount[]
    expect(deletableAccounts({ accounts }).map((a) => a.id)).toEqual(['a'])
  })

  it('takes the place of the targets', () => {
    const form = { web, target_ids: [], planner_target_id: 'p1', authorized: true, budget: DEFAULT_BUDGET }
    expect(startProblem(form, null)).toBe('')
    expect(startProblem({ ...form, web: { ...web, url: '' } }, null)).toContain('address')
  })
})

describe('the scope of a session', () => {
  const project = { hosts: ['example.com', '*.example.com'], excluded: ['pay.example.com'] }
  const web = { ...NEW_WEB, url: 'https://app.example.com/' }

  it('takes over the project’s scope when there is one', () => {
    const fresh = sessionScope(null)
    expect(scopeMode(fresh, project)).toBe('project')
    expect(withScope(web, fresh, project)).toMatchObject({ project_scope: true, allowed_hosts: [], excluded_hosts: [] })
    expect(scopeMode(fresh, undefined)).toBe('host')
    expect(withScope(web, fresh, { hosts: [], excluded: ['pay.example.com'] })).toMatchObject({ project_scope: false, allowed_hosts: [] })
  })

  it('can be narrower', () => {
    expect(withScope(web, { ...sessionScope(null), mode: 'host' }, project)).toMatchObject({ project_scope: false, allowed_hosts: [] })
    const rows = { hosts: [{ host: 'api.example.com', reach: 'host' as const }], excluded: [] }
    expect(withScope(web, { mode: 'custom', rows }, project)).toMatchObject({ project_scope: false, allowed_hosts: ['api.example.com'] })
  })

  it('starts with the choice of the last session', () => {
    expect(sessionScope({ ...web, project_scope: true, allowed_hosts: project.hosts }).mode).toBeNull()
    expect(sessionScope({ ...web, allowed_hosts: ['api.example.com'] })).toEqual({ mode: 'custom', rows: { hosts: [{ host: 'api.example.com', reach: 'host' }], excluded: [] } })
  })
})
