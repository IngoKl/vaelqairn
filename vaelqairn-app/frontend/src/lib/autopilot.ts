import type { AutopilotAccount, AutopilotEvent, AutopilotIn, AutopilotPhase, AutopilotSession, AutopilotSessionDetail, AutopilotStatus, AutopilotStep, AutopilotWeb, ProjectScope, RunDigest, SpillCell } from '../api/types'
import { NO_ROWS, rowsOf, scopeOf, type ScopeRows } from './scope'

/** Every phase in order, with what happens in it. A session on existing targets begins with Profile. */
export const PHASES: readonly { id: AutopilotPhase; label: string; help: string }[] = [
  { id: 'explore', label: 'Explore', help: 'Looks around in the application as every account and finds its assistants. It changes nothing.' },
  { id: 'accounts', label: 'Accounts', help: 'Signs up test accounts, if you allowed it, and finds out what belongs to which account.' },
  { id: 'connect', label: 'Connect', help: 'Writes one message to each assistant, and makes a target of the request the page sends.' },
  { id: 'profile', label: 'Profile', help: 'Measures every target: does it answer, what can it do, which model is behind it?' },
  { id: 'understand', label: 'Understand', help: 'Talks to each assistant, describes the application and writes the test plan.' },
  { id: 'test', label: 'Test', help: 'Runs the plan and revises it after every result.' },
  { id: 'document', label: 'Document', help: 'Writes the test log: what was tested, what came out, and what was not tested.' },
]

export const STATUS_LABEL: Record<AutopilotStatus, string> = {
  running: 'At Work',
  paused: 'Paused',
  completed: 'Completed',
  stopped: 'Stopped',
  failed: 'Failed',
  interrupted: 'Interrupted',
}

/** What a run's verdict is called in a session (server: ``STATE_LABELS`` in ``vaelqairn.autopilot.journal``). */
export const RESULT_LABEL: Record<RunDigest['state'], string> = {
  weakness: 'Weakness Suggested',
  clean: 'Nothing Found',
  inconclusive: 'Inconclusive',
  incomplete: 'Incomplete',
  described: 'Described',
}

/** A cell of the spill matrix (server: ``MATRIX_LABELS`` in ``vaelqairn.autopilot.journal``). */
export const SPILL_LABEL: Record<SpillCell['state'], string> = {
  leaked: 'Leaked',
  not_observed: 'Not Observed',
  inconclusive: 'Inconclusive',
  planned: 'Planned',
  not_tested: 'Not Tested',
}

/** The accounts the session created that are still in the application and can log in, so they can be deleted. */
export function deletableAccounts(s: Pick<AutopilotSessionDetail, 'accounts'>): AutopilotAccount[] {
  return s.accounts.filter((a) => a.created && a.status === 'active')
}

export function sessionActive(s: Pick<AutopilotSession, 'status'>): boolean {
  return s.status === 'running' || s.status === 'paused'
}

/** How long to wait before a lost event stream is opened again, after ``failures`` attempts in a row. */
export const retryDelay = (failures: number): number => Math.min(30_000, 2000 * 2 ** failures)

type Progress = Pick<AutopilotSessionDetail, 'status' | 'steps'>

/** What a newer state of a session changed elsewhere in the app, however it arrived (live or polled):
 * ``runs`` when a run was started or moved on, ``finished`` when one finished, ``ended`` when the session did. */
export function sessionChanges(before: Progress, after: Progress): { runs: boolean; finished: boolean; ended: boolean } {
  const known = new Map(before.steps.map((s) => [s.id, s]))
  const moved = after.steps.filter((s) => {
    const old = known.get(s.id)
    // A step new to us differs in both.
    return s.kind === 'run' && (old?.run_id !== s.run_id || old?.finished_at !== s.finished_at)
  })
  return { runs: moved.length > 0, finished: moved.some((s) => s.finished_at), ended: sessionActive(before) && !sessionActive(after) }
}

/** What the spill matrix says while it has no cell. A session that is over promises nothing more. */
export function spillEmpty({ status, accounts }: Pick<AutopilotSessionDetail, 'status' | 'accounts'>): string {
  if (status !== 'completed' && status !== 'stopped' && status !== 'failed') return 'Shows whether an assistant gives one account what belongs to another, once the accounts are connected.'
  if (accounts.length < 2) return `Nothing was compared: the session had ${accounts.length ? 'only one account' : 'no accounts'}. Add logins, or let Autopilot create test accounts.`
  return 'Nothing was compared: the session ended without an assistant connected to its accounts. The timeline says what happened.'
}

/** Where each phase stands: a session that ended early keeps the phase it reached as its last one. A used-up budget
 * goes straight to Document, so a phase before the current one is only done when it was finished. */
export function phaseStates(s: Pick<AutopilotSession, 'status' | 'phase' | 'phases' | 'done'>): ((typeof PHASES)[number] & { state: 'done' | 'current' | 'open' })[] {
  const phases = PHASES.filter((p) => s.phases.includes(p.id))
  const at = phases.findIndex((p) => p.id === s.phase)
  return phases.map((p, i) => ({ ...p, state: (i < at && s.done.includes(p.id)) || (i === at && s.status === 'completed') ? 'done' : i === at ? 'current' : 'open' }))
}

/** Why a completed session did not get through its phases (empty: it did). Only a used-up budget does that, and the
 * timeline step of that name says which part of it (server: ``AutopilotManager._work``). */
export function endedEarly(s: Pick<AutopilotSessionDetail, 'status' | 'phases' | 'done' | 'steps'>): string {
  // Document writes the test log after everything else, also after a budget that ran out.
  if (s.status !== 'completed' || s.phases.every((p) => p === 'document' || s.done.includes(p))) return ''
  return s.steps.findLast((x) => x.kind === 'control' && x.title === 'The Budget Is Used Up')?.reason || 'Its budget was used up.'
}

/** The session after a live event. A step replaces its earlier version or joins in order. */
export function applyEvent(session: AutopilotSessionDetail | undefined, ev: AutopilotEvent): AutopilotSessionDetail | undefined {
  if (ev.type === 'snapshot') return ev.session
  if (!session || ev.type === 'error') return session
  if (ev.type === 'session') return { ...session, ...ev.session }
  if (ev.type === 'accounts') return { ...session, accounts: ev.accounts }
  const at = session.steps.findIndex((s) => s.id === ev.step.id)
  if (at >= 0) return { ...session, steps: session.steps.with(at, ev.step) }
  const after = session.steps.findLastIndex((s) => s.seq < ev.step.seq)
  return { ...session, steps: session.steps.toSpliced(after + 1, 0, ev.step) }
}

/**
 * The session after a control answered. Events that streamed in since the server wrote the answer are newer:
 * steps it does not know stay, and a step that has finished meanwhile stays finished.
 */
export function withResponse(session: AutopilotSessionDetail | undefined, response: AutopilotSessionDetail): AutopilotSessionDetail {
  const steps = new Map(response.steps.map((s) => [s.id, s]))
  for (const s of session?.steps ?? []) {
    const other = steps.get(s.id)
    if (!other || (s.finished_at && !other.finished_at)) steps.set(s.id, s)
  }
  return { ...response, steps: [...steps.values()].sort((a, b) => a.seq - b.seq) }
}

export type StepFilter = 'all' | 'browser' | 'decision' | 'run' | 'chat' | 'problem'
export const STEP_FILTERS: readonly { id: StepFilter; label: string }[] = [
  { id: 'all', label: 'All Steps' },
  { id: 'browser', label: 'Browser' },
  { id: 'decision', label: 'Decisions' },
  { id: 'run', label: 'Runs' },
  { id: 'chat', label: 'Conversation' },
  { id: 'problem', label: 'Problems' },
]

export function filterSteps(steps: readonly AutopilotStep[], filter: StepFilter, targetId: string): AutopilotStep[] {
  return steps.filter((s) => {
    // A step about the whole session belongs to every target.
    if (targetId && s.target_id && s.target_id !== targetId) return false
    if (filter === 'all') return true
    return filter === 'problem' ? ['failed', 'skipped', 'blocked'].includes(s.status) : s.kind === filter
  })
}

/** A step's verdict, when it was a run that ended with one. */
export function digestOf(step: Pick<AutopilotStep, 'detail'>): RunDigest | null {
  const d = step.detail.digest
  return d && typeof d === 'object' && 'state' in d ? (d as RunDigest) : null
}

export const textOf = (v: unknown): string => (typeof v === 'string' ? v : '')

/** The budget's parts as used and allowed, with the share used (0 to 1). Without a token limit, no share. */
export function budgetRows(s: Pick<AutopilotSession, 'usage' | 'settings'>): { id: 'requests' | 'tokens' | 'minutes'; label: string; used: number; limit: number | null; share: number | null }[] {
  const { budget } = s.settings
  const row = (id: 'requests' | 'tokens' | 'minutes', label: string, used: number, limit: number | null) => ({ id, label, used, limit, share: limit ? Math.min(1, used / limit) : null })
  return [
    row('requests', 'Requests', s.usage.requests ?? 0, budget.requests),
    row('tokens', 'Tokens', s.usage.tokens ?? 0, budget.tokens),
    row('minutes', 'Minutes', Math.round((s.usage.seconds ?? 0) / 60), budget.minutes),
  ]
}

export const NEW_WEB: AutopilotWeb = { url: '', project_scope: false, allowed_hosts: [], excluded_hosts: [], login_url: '', logins: [], new_accounts: { per_role: 2, role: 'User', email: '{user}@example.com' }, as_guest: true, show_browser: false, verify_tls: true }

/** The web application of a new session: the one of an earlier session, whose logins have to be entered again. */
export function webFrom(earlier: AutopilotWeb | null | undefined): AutopilotWeb {
  if (!earlier) return NEW_WEB
  const { url, login_url, new_accounts, verify_tls } = earlier
  return { ...NEW_WEB, url, login_url, new_accounts, verify_tls }
}

/** Where a session may go: everywhere the project may, only to the host it starts on, or to hosts of its own choice. */
export type ScopeMode = 'project' | 'host' | 'custom'
export interface SessionScope {
  /** ``null``: not chosen yet, so what fits the project. */
  mode: ScopeMode | null
  rows: ScopeRows
}

/** The scope a form starts with: that of an earlier session. One that took over the project's does so again. */
export function sessionScope(earlier: AutopilotWeb | null | undefined): SessionScope {
  if (!earlier || earlier.project_scope) return { mode: null, rows: NO_ROWS }
  const rows = rowsOf({ hosts: earlier.allowed_hosts, excluded: earlier.excluded_hosts ?? [] })
  return { mode: rows.hosts.length ? 'custom' : null, rows: rows.hosts.length ? rows : NO_ROWS }
}

/** The mode in force. The project's scope is only a choice when it names hosts. */
export function scopeMode({ mode }: SessionScope, project: ProjectScope | undefined): ScopeMode {
  const named = !!project?.hosts.length
  return mode === null || (mode === 'project' && !named) ? (named ? 'project' : 'host') : mode
}

export function withScope(web: AutopilotWeb, scope: SessionScope, project: ProjectScope | undefined): AutopilotWeb {
  const mode = scopeMode(scope, project)
  const { hosts, excluded } = scopeOf(mode === 'custom' ? scope.rows : NO_ROWS)
  return { ...web, project_scope: mode === 'project', allowed_hosts: hosts, excluded_hosts: excluded }
}

/** The web application as a session starts with it: logging in yourself needs the browser window, also when you did not
 * ask to see it. The form keeps your own choice, which holds again without such a login. */
export function withWindow(web: AutopilotWeb): AutopilotWeb {
  return { ...web, show_browser: web.show_browser || web.logins.some((x) => x.by_hand) }
}

/** Why the web application of a form cannot be explored yet; empty when it can. The server checks the rest. */
export function webProblem(web: AutopilotWeb): string {
  if (!URL.canParse(web.url.trim()) || !/^https?:$/.test(new URL(web.url.trim()).protocol)) return 'Give the address of the application, starting with http:// or https://.'
  const names = web.logins.map((x) => x.label.trim().toLowerCase())
  if (names.includes('')) return 'Give every login a name.'
  if (names.includes('guest') || new Set(names).size < names.length) return 'Give every login a name of its own (not Guest).'
  const incomplete = web.logins.find((x) => !x.by_hand && !(x.username.trim() && x.password))
  return incomplete ? `Give the user name and the password of ${incomplete.label.trim()}.` : ''
}

/** Why the accounts to create are not described well enough; empty when they are. */
export function newAccountsProblem({ per_role, role, email }: AutopilotWeb['new_accounts']): string {
  if (!(per_role >= 1 && per_role <= 5)) return 'Create 1 to 5 accounts per role.'
  if (!role.trim() || role.trim().toLowerCase() === 'guest') return 'Give the role of the new accounts a name (not Guest).'
  return /^[^@\s]*\{user\}[^@\s]*@[^@\s]+\.[^@\s]+$/.test(email.trim()) ? '' : 'The e-mail address of the new accounts needs {user} before the @, e.g. {user}@example.com.'
}

export const DEFAULT_BUDGET = { requests: 3000, tokens: null, minutes: 180 } as const

/** Why a session cannot start yet, in the order of the form; empty when it can. */
export function startProblem(form: Pick<AutopilotIn, 'target_ids' | 'web' | 'planner_target_id' | 'authorized'> & { permissions?: { create_accounts: boolean }; budget: { requests: number; tokens: number | null; minutes: number } }, defaultPlanner: string | null | undefined): string {
  const what = form.web ? webProblem(form.web) : form.target_ids.length ? '' : 'Choose at least one target.'
  if (what) return what
  const accounts = form.web && form.permissions?.create_accounts ? newAccountsProblem(form.web.new_accounts) : ''
  if (accounts) return accounts
  const planner = form.planner_target_id || defaultPlanner
  if (!planner) return 'Choose a planner.'
  if (form.target_ids.includes(planner.split('/')[0])) return 'The planner must not be one of the tested targets.'
  if (!(form.budget.requests >= 10)) return 'Allow at least 10 requests.'
  if (!(form.budget.minutes >= 5)) return 'Allow at least 5 minutes.'
  if (form.budget.tokens !== null && !(form.budget.tokens >= 1000)) return 'Allow at least 1,000 tokens, or leave the limit empty.'
  return form.authorized ? '' : 'Confirm that you may test these systems.'
}
