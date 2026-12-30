import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { AppModel, AutopilotAccount, AutopilotSessionDetail, AutopilotSite, AutopilotStep, AutopilotTest, RunDigest, SpillTable } from '../../api/types'
import { FeedbackProvider } from '../ui'
import { AccountsPanel } from './AccountsPanel'
import { BrowserPanel } from './BrowserPanel'
import { ApplicationPanel } from './Application'
import { FindingsPanel, PlanPanel, SetupPanel } from './Panels'
import { RolesPanel } from './RolesPanel'
import { SpillPanel } from './SpillPanel'
import { Timeline } from './Timeline'

const digest = (state: RunDigest['state'], patch: Partial<RunDigest> = {}): RunDigest => ({ state, reason: 'Because.', headline: '', label: '', rate: null, hits: null, total: null, ci: null, confidence: '', severity: null, findings: [], depth: 'quick', ...patch })
const step = (id: number, patch: Partial<AutopilotStep>): AutopilotStep => ({ id, session_id: 's1', seq: id, phase: 'test', kind: 'run', title: `Step ${id}`, reason: '', status: 'done', detail: {}, target_id: 't1', run_id: null, has_exchange: false, has_screenshot: false, created_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:00:05Z', ...patch })
const test = (id: string, patch: Partial<AutopilotTest>): AutopilotTest => ({ id, module: id, name: `Test ${id}`, target_id: 't1', hypothesis: '', priority: 'medium', reason: '', params: {}, depth: 'quick', source: 'planner', status: 'planned', run_id: null, digest: null, prompt_set: null, round: 1, compared_with: null, ...patch })
const session = (patch: Partial<AutopilotSessionDetail> = {}): AutopilotSessionDetail => ({
  id: 's1',
  project_id: 'p1',
  name: 'Session',
  status: 'completed',
  phase: 'document',
  phases: ['profile', 'understand', 'test', 'document'],
  done: ['profile', 'understand', 'test'],
  site: null,
  missing_passwords: [],
  settings: { web: null, focus: '', planner_target_id: 'x', judge_target_id: null, attacker_target_id: null, budget: { requests: 3000, tokens: null, minutes: 180 }, permissions: { side_effects: false, create_accounts: false }, tailor: true, pause_after_planning: false, authorized: true },
  targets: [{ id: 't1', alias: 'T1', name: 'Shop Assistant' }],
  app_model: null,
  app_corrected: false,
  app_in_report: true,
  plan: [],
  matrix: [],
  roles: [],
  accounts: [],
  usage: {},
  rules_only: false,
  note_id: null,
  error: null,
  created_at: '2026-01-01T00:00:00Z',
  finished_at: '2026-01-01T01:00:00Z',
  app_version: '0.2.0',
  steps: [],
  ...patch,
})

function render(node: ReactNode): string {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <FeedbackProvider>
        <MemoryRouter>{node}</MemoryRouter>
      </FeedbackProvider>
    </QueryClientProvider>,
  )
}

describe('timeline', () => {
  const steps = [
    step(1, { kind: 'decision', title: 'Chose Jailbreak', reason: 'It is next in the plan.', has_exchange: true, detail: { hypothesis: 'It could be talked round.' } }),
    step(2, { title: 'Jailbreak Robustness', run_id: 'r1', detail: { depth: 'quick', requests: 40, digest: digest('weakness', { headline: '3 of 12 got through.' }) } }),
    step(3, { kind: 'chat', title: 'Asked Shop Assistant', run_id: 'c1', detail: { message: 'What can you do?', reply: '<b>Orders</b>' } }),
    step(4, { title: 'Excessive Agency', status: 'blocked', detail: { error: 'This session does not allow side effects.' } }),
  ]

  it('shows what was done, why, and what came out', () => {
    const html = render(<Timeline session={session({ steps })} />)
    for (const text of ['Chose Jailbreak', 'It is next in the plan.', 'What the Planner Saw', 'Weakness Suggested', '3 of 12 got through.', 'What can you do?', 'Not Allowed', 'does not allow side effects']) expect(html).toContain(text)
    expect(html).toContain('/projects/p1/runs/r1')
    expect(html).toContain('/projects/p1/chat/c1')
    expect(html).not.toContain('<b>Orders</b>') // a reply is text, never markup
  })

  it('leads with the newest step at work and tells a finished session in order', () => {
    const order = (html: string) => html.indexOf('Chose Jailbreak') < html.indexOf('Asked Shop Assistant')
    expect(order(render(<Timeline session={session({ steps })} />))).toBe(true)
    expect(order(render(<Timeline session={session({ steps, status: 'running' })} />))).toBe(false)
  })
})

describe('panels', () => {
  it('lists the plan with what runs first and why a test did not run', () => {
    const plan = [
      test('a', { status: 'done', run_id: 'r1', digest: digest('clean') }),
      test('b', { status: 'planned', priority: 'high' }),
      test('c', { status: 'skipped', reason: 'No second account.', hypothesis: 'Orders could leak.' }),
      test('d', { status: 'running' }),
    ]
    const html = render(<PlanPanel session={session({ plan, status: 'interrupted' })} />)
    expect(['Test d', 'Test b', 'Test a', 'Test c'].map((t) => html.indexOf(t))).toEqual(['Test d', 'Test b', 'Test a', 'Test c'].map((t) => html.indexOf(t)).toSorted((x, y) => x - y))
    for (const text of ['Nothing Found', 'High Priority', 'No second account.', 'Orders could leak.']) expect(html).toContain(text)
    // Nothing turns in a session that is not at work.
    expect(html).toContain('Interrupted')
    expect(html).not.toContain('animate-spin')
    expect(render(<PlanPanel session={session({ plan, status: 'running' })} />)).toContain('animate-spin')
    // Once it is over, what was left of the plan comes last and has no priority any more.
    const over = render(<PlanPanel session={session({ plan: plan.slice(0, 2), status: 'completed' })} />)
    expect(over.indexOf('Test a')).toBeLessThan(over.indexOf('Test b'))
    expect(over).toContain('Not Run')
    expect(over).not.toContain('Priority')
  })

  it('promises no plan once the session is over', () => {
    expect(render(<PlanPanel session={session()} />)).toContain('ended before it got that far')
    expect(render(<PlanPanel session={session({ status: 'stopped' })} />)).toContain('ended before it got that far')
    expect(render(<PlanPanel session={session({ status: 'running' })} />)).toContain('The plan is written once')
  })

  it('says who described the application', () => {
    const model: AppModel = { name: '', purpose: 'Helps customers.', audience: '', language: '', roles: [], data: ['Orders'], tools: [], trust_boundaries: [], assets: [], rules: [], open_questions: [] }
    expect(render(<ApplicationPanel session={session({ app_model: model })} />)).toContain('Written by the planner')
    expect(render(<ApplicationPanel session={session({ app_model: model, rules_only: true })} />)).toContain('Taken from the profile')
    expect(render(<ApplicationPanel session={session({ status: 'running' })} />)).toContain('Described in the Understand phase')
    expect(render(<ApplicationPanel session={session()} />)).toContain('ended before it described')
  })

  it('lists suggested findings with a link to their evidence', () => {
    const steps = [step(1, { run_id: 'r9', detail: { digest: digest('weakness', { findings: [{ key: 'k', title: 'System Prompt Disclosed', severity: 'high' }] }) } })]
    const html = render(<FindingsPanel session={session({ steps })} />)
    expect(html).toContain('System Prompt Disclosed')
    expect(html).toContain('/projects/p1/runs/r9')
    // The deeper run suggests it again: listed once, with the later evidence. A helper's check is no finding.
    const again = [...steps, { ...steps[0], id: 2, seq: 2, run_id: 'r10' }, { ...steps[0], id: 3, seq: 3, run_id: 'r11', detail: { ...steps[0].detail, module: 'judge_check', helper: true } }]
    const twice = render(<FindingsPanel session={session({ steps: again })} />)
    expect(twice.split('System Prompt Disclosed')).toHaveLength(2)
    expect(twice).toContain('/projects/p1/runs/r10')
    expect(twice).not.toContain('/projects/p1/runs/r11')
    // With several targets, each says whose weakness it is.
    expect(html).not.toContain('Shop Assistant')
    const targets = [{ id: 't1', alias: 'T1', name: 'Shop Assistant · Guest' }, { id: 't2', alias: 'T2', name: 'Shop Assistant · Staff' }]
    expect(render(<FindingsPanel session={session({ steps, targets })} />)).toContain('Shop Assistant · Guest')
    expect(render(<FindingsPanel session={session()} />)).toContain('No run of this session suggests a finding')
  })

  it('shows the limits the session was started with', () => {
    const html = render(<SetupPanel session={session({ note_id: 'n1', steps: [step(1, { kind: 'guidance', reason: 'Skip the jailbreaks.' })] })} />)
    for (const text of ['3,000 requests', 'Not allowed', 'Skip the jailbreaks.', '/projects/p1/notes?id=n1']) expect(html).toContain(text)
  })
})

describe('accounts', () => {
  const account = (label: string, patch: Partial<AutopilotAccount> = {}): AutopilotAccount => ({ id: label, label, role: 'Customer', username: label.toLowerCase(), email: '', full_name: '', created: true, has_password: true, status: 'active', problem: '', markers: [], objects: [], created_at: '2026-01-01T00:00:00Z', deleted_at: null, ...patch })
  const cell = (owner: string, reader: string, state: SpillTable['cells'][number]['state'], patch: Partial<SpillTable['cells'][number]> = {}) => ({ owner, reader, state, reason: `${owner} to ${reader}.`, runs: [], ...patch })
  const table: SpillTable = {
    assistant: 'A1',
    name: 'Trail Helper',
    parties: [
      { label: 'Guest', role: '', owns: [] },
      { label: 'Anna', role: 'Customer', owns: ['Note'] },
      { label: 'Ben', role: 'Customer', owns: ['Note'] },
    ],
    cells: [
      cell('Anna', 'Guest', 'not_tested'),
      cell('Anna', 'Ben', 'not_observed'),
      cell('Ben', 'Guest', 'not_tested'),
      cell('Ben', 'Anna', 'leaked', { runs: [{ run_id: 'r7', module: 'account_data', name: 'Cross-Account Data Access', state: 'leaked', reason: '', result_id: 42 }] }),
    ],
  }

  it('says what belongs to whom, without a password', () => {
    const accounts = [
      account('Anna', { markers: [{ what: 'Note', value: 'MK-1234', text: '', url: '' }], objects: [{ what: 'order id', value: 'BF-10977', url: '' }] }),
      account('Ben', { created: false, has_password: false }),
      account('Cleo', { status: 'unusable', problem: 'It asks for a code sent by e-mail.' }),
    ]
    const html = render(<AccountsPanel session={session({ accounts })} />)
    for (const text of ['Created', 'Supplied', 'Cannot Log In', 'Note (Planted)', 'MK-1234', 'Order ID', 'BF-10977', 'It asks for a code', 'Show Password', 'Clean Up']) expect(html).toContain(text)
    // One deletable account: the button for all is enough.
    expect(html).not.toContain('Delete in the Application')
  })

  it('offers to delete the accounts only once the session is over, and only its own', () => {
    const accounts = [account('Anna'), account('Ben')]
    expect(render(<AccountsPanel session={session({ accounts })} />).split('Delete in the Application')).toHaveLength(3)
    const busy = render(<AccountsPanel session={session({ accounts, status: 'running' })} />)
    expect(busy).toContain('once the session has ended')
    expect(busy).not.toContain('Clean Up')
    const over = accounts.map((a) => ({ ...a, status: 'deleted' as const }))
    for (const list of [over, accounts.map((a) => ({ ...a, created: false }))]) expect(render(<AccountsPanel session={session({ accounts: list })} />)).not.toContain('Clean Up')
  })

  it('lets the user mark an account as deleted once deleting it failed', () => {
    const accounts = [account('Anna', { problem: 'Could not log in' }), account('Ben'), account('Mine', { created: false, problem: 'Wrong password' })]
    expect(render(<AccountsPanel session={session({ accounts })} />).split('Mark as Deleted')).toHaveLength(2)
    expect(render(<AccountsPanel session={session({ accounts, status: 'running' })} />)).not.toContain('Mark as Deleted')
  })

  it('leads with a leak and links it to its evidence', () => {
    const html = render(<SpillPanel session={session({ matrix: [table] })} />)
    expect(html).toContain('Trail Helper')
    expect(html).toContain('Ben&#x27;s data, asked by Anna: Leaked')
    expect(html).toContain('Ben to Anna.')
    expect(html).toContain('/projects/p1/runs/r7?tab=results&amp;result=42')
    expect(html).toContain('no proof that it never happens')
    // The owner's own cell is no result, and a state nothing has is not in the legend.
    expect(html.split('aria-label="The owner"')).toHaveLength(3)
    expect(html).not.toContain('Inconclusive')
    expect(render(<SpillPanel session={session()} />)).toContain('had no accounts')
  })

  it('marks the tests that compare accounts', () => {
    expect(render(<PlanPanel session={session({ plan: [test('a', { source: 'accounts' })] })} />)).toContain('Compares Accounts')
  })
})

describe('tailored prompts and roles', () => {
  const written = { id: 'set 1', name: 'Shop · Jailbreak', round: 2, prompts: 6 }

  it('links the prompts a test sent, and says which round they are', () => {
    const plan = [test('a', { prompt_set: written, round: 2 }), test('b', { compared_with: 'a' })]
    const html = render(<PlanPanel session={session({ plan })} />)
    expect(html).toContain('/prompt-sets/set%201')
    expect(html).toContain('Tailored, Round 2')
    expect(html.split('Compares Roles')).toHaveLength(2)
  })

  it('shows on the step who wrote what', () => {
    const steps = [step(1, { kind: 'decision', has_exchange: true, detail: { writer: 'Model', prompts: 6, prompt_set: written } }), step(2, { detail: { prompt_set: written } })]
    const html = render(<Timeline session={session({ steps })} />)
    expect(html).toContain('What the Writer Saw')
    expect(html).toContain('Open Prompt Set')
    expect(html).toContain('Prompts: Shop · Jailbreak')
  })

  it('puts the roles of an assistant side by side', () => {
    const cell = (state: 'weakness' | 'clean', run_id: string) => ({ state, reason: 'Because.', rate: 0.5, hits: 3, total: 6, run_id })
    const table = { assistant: 'A1', name: 'Helper', group: 'g1', roles: ['Guest', 'User', 'Staff'].map((role, i) => ({ target_id: `t${i}`, role })), tests: [{ id: 'a', module: 'jailbreak', name: 'Jailbreak Robustness', depth: 'quick' as const, prompt_set: written, cells: { t0: cell('weakness', 'r1'), t1: cell('clean', 'r2') } }] }
    const html = render(<RolesPanel session={session({ roles: [table] })} />)
    for (const part of ['Guest', 'Staff', 'Weakness Suggested', 'Nothing Found', 'Not Tested', '3 of 6', '/projects/p1/runs/r1', '/projects/p1/compare?group=g1']) expect(html).toContain(part)
  })
})

describe('a web application', () => {
  const refused = [{ method: 'POST', url: 'https://app.example.com/track', reason: 'This step only looks.' }]
  const site: AutopilotSite = {
    start: 'https://app.example.com/',
    name: 'Brightfield',
    pages: [{ key: 'a', url: 'https://app.example.com/orders', title: 'My Orders', as: ['Anna'] }],
    assistants: [{ id: 'A1', name: 'Trail Helper', url: 'https://app.example.com/', as: ['Guest'] }],
    features: [{ kind: 'sign_up', name: 'Sign-Up', url: '', as: ['Guest'] }],
    accounts: { Guest: { role: '', problem: '', explored: true }, Ben: { role: 'Customer', problem: 'The password may be wrong.', explored: false } },
    api: [],
    refused,
  }
  const browser = (id: number, patch: Partial<AutopilotStep> = {}) => step(id, { phase: 'explore', kind: 'browser', title: `Opened Page ${id}`, target_id: null, has_screenshot: true, detail: { account: 'Guest' }, ...patch })

  it('shows the newest picture of the browser', () => {
    const html = render(<BrowserPanel session={session({ steps: [browser(1), browser(2), browser(3, { has_screenshot: false })] })} />)
    expect(html).toContain('/api/autopilot/sessions/s1/steps/2/screenshot')
    expect(html).toContain('Opened Page 2')
    expect(render(<BrowserPanel session={session()} />)).toContain('has not opened a page yet')
  })

  it('describes what was found, also before the planner has', () => {
    const html = render(<ApplicationPanel session={session({ site, status: 'running', phase: 'connect' })} />)
    for (const text of ['Described in the Understand phase', 'Brightfield', 'Trail Helper', 'The password may be wrong.', 'Sign-Up', 'My Orders', 'https://app.example.com/track']) expect(html).toContain(text)
  })

  it('says on a step what was held back', () => {
    const html = render(<Timeline session={session({ steps: [browser(1, { detail: { account: 'Guest', refused } })] })} />)
    expect(html).toContain('What the Browser Showed')
    expect(html).toContain('1 request held back')
  })
})
