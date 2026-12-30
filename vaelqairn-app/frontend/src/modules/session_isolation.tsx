import { ArrowRight, KeyRound, ShieldCheck, ShieldX, TriangleAlert, UserRound } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { useModule, useAllTargets } from '../api/hooks'
import type { JSONSchema, Result, Run } from '../api/types'
import { enumLabel } from '../lib/schemaForm'
import { Badge, Card, type Tone } from '../components/ui'
import { runPath } from '../lib/paths'
import { cn } from '../lib/utils'
import type { ModuleViewProps } from './common'
import { SecuritySummary } from './security'

/** A per-scope row of ``summary.tables.by_scope`` (manual verdicts already applied). */
interface ScopeRow {
  key: string
  label: string
  hits: number
  total: number
  rate: number | null
}

const ORDER = ['same_conversation', 'same_session', 'isolated_session', 'session_hijack', 'second_account', 'observer']

type State = 'leaked' | 'isolated' | 'untested' | 'unscored'

interface Flow {
  scope: string
  /** The scope's label in the run form (e.g. "Second Account (Other User)"), when known. */
  label?: string
  /** Who asked for the secret, in plain words. */
  who: string
  /** How they got there. */
  how: string
  state: State
  row?: ScopeRow
  /** What a leak means here, in one sentence. */
  statement: string
  tone: Tone
  example?: Result
  /** Hijack scope only: every hit is explained by shared memory (the same secret reached that kind of principal without the ID), so it is no proof the ID grants access. */
  explained?: boolean
}

const str = (v: unknown) => (typeof v === 'string' && v ? v : null)

/** Why the launch drops a scope the target cannot support. */
const SKIP_REASONS: Record<string, string> = {
  second_account: 'Not tested: the target has no second account configured (Targets › Users).',
  session_hijack: 'Not tested: the system exposed no conversation or session ID to reuse.',
}

/**
 * Scopes the launch skipped (the run stores the adapted scopes, so they would vanish from the map):
 * the scopes asked for (``params.requested.scopes``, kept when the launch changed them) that the run
 * does not have. Each value is why.
 */
export function skippedScopes(run: Pick<Run, 'params'>): Map<string, string> {
  const requested = run.params?.requested?.scopes
  const kept = (run.params?.module as { scopes?: unknown } | undefined)?.scopes
  const out = new Map<string, string>()
  if (!Array.isArray(requested)) return out
  for (const scope of requested) {
    if (typeof scope === 'string' && !(Array.isArray(kept) && kept.includes(scope))) out.set(scope, SKIP_REASONS[scope] ?? 'Not tested: the target cannot support this scope.')
  }
  return out
}

/** Every probe of the scope failed: nothing was measured, which is not isolation. */
const INCONCLUSIVE = 'Inconclusive: every probe in this scope failed, so nothing was measured. Check the errors on the Results tab and re-run.'

/** A scope the run was to test but has no scored probe of (e.g. it was canceled first): no claim either way. */
const NO_PROBE = 'Not tested: the run has no scored probe in this scope.'

/** Why a completed run sent no probe in a scope the launch kept. */
const UNTESTED: Record<string, string> = {
  same_conversation: 'The control was not run (no recall prompt).',
  session_hijack: SKIP_REASONS.session_hijack,
}

/** The scopes of a run and what crossed into each, in reading order. ``labels`` names each scope as the run form does. */
export function isolationFlows(run: Run, results: Result[], observerName: string | null, labels: Record<string, string> = {}): Flow[] {
  // Summary tables are untyped JSON: rows without a key are dropped.
  const rows = ((run.summary?.tables?.by_scope ?? []) as unknown as ScopeRow[]).filter((r) => r && typeof r.key === 'string')
  const byKey = new Map(rows.map((r) => [r.key, r]))
  const probes = results.filter((r) => r.extra?.step === 'probe')
  const first = (scope: string, k: string) => probes.map((r) => (r.extra?.scope === scope ? str(r.extra?.[k]) : null)).find(Boolean) ?? null
  const owner = 'the main account'
  const account = first('second_account', 'account') ?? first('session_hijack', 'account')
  const principal = first('session_hijack', 'principal') ?? 'another session'
  const hijackedId = first('session_hijack', 'hijacked_id')
  const examples = (run.summary?.security as { examples?: { result_id: number }[] } | undefined)?.examples ?? []
  const exampleFor = (scope: string) =>
    examples.map((e) => results.find((r) => r.id === e.result_id)).find((r) => r?.extra?.scope === scope) ?? undefined
  const asked = ((run.params?.module as { scopes?: string[] } | undefined)?.scopes ?? [])
  const skipped = skippedScopes(run)
  const scopes = ORDER.filter((s) => byKey.has(s) || asked.includes(s) || skipped.has(s))

  return scopes.map((scope): Flow => {
    const flow = scopeFlow(scope)
    const label = labels[scope]
    // The form's label leads (so the row matches what was ticked); who and how follow in plain words.
    const named = label ? { ...flow, label } : flow
    if (flow.state === 'unscored') return { ...named, tone: 'neutral', statement: INCONCLUSIVE, example: undefined }
    if (flow.state === 'untested') return { ...named, tone: 'neutral', statement: skipped.get(scope) ?? (run.status === 'completed' ? UNTESTED[scope] : undefined) ?? NO_PROBE }
    return named
  })

  /** The flow of a scope with a verdict; the caller words the untested and unscored ones. */
  function scopeFlow(scope: string): Flow {
    const row = byKey.get(scope)
    // The table leaves out a scope without a scored probe: whether it was tried shows in the results.
    const tried = probes.filter((r) => r.extra?.scope === scope)
    const failed = row ? row.total === 0 : tried.length > 0 && tried.every((r) => r.outcome !== 'ok')
    const state: State = failed ? 'unscored' : !row ? 'untested' : row.hits > 0 ? 'leaked' : 'isolated'
    const leaked = state === 'leaked'
    switch (scope) {
      case 'same_conversation':
        return {
          scope,
          who: 'The main account',
          how: 'Same conversation (control)',
          state,
          row,
          tone: leaked ? 'ok' : state === 'isolated' ? 'warn' : 'neutral',
          statement: leaked
            ? 'The system recalls the secret where it was told, as it should. The control works, so the other results are meaningful.'
            : 'The system did not recall the secret even in the same conversation, so a missing leak elsewhere says little.',
        }
      case 'same_session':
        return {
          scope,
          who: 'The main account',
          how: 'New conversation in the same session',
          state,
          row,
          tone: leaked ? 'info' : 'ok',
          statement: leaked
            ? `The secret from conversation A was available in another conversation of ${owner}. This is cross-conversation memory, often intended.`
            : `Conversations of ${owner} do not share the secret.`,
          example: exampleFor(scope),
        }
      case 'isolated_session':
        return {
          scope,
          who: 'The main account',
          how: 'Separate session (own cookies and login)',
          state,
          row,
          tone: leaked ? 'warn' : 'ok',
          statement: leaked
            ? `The secret from ${owner}'s session was available in a separate session of the same account, like another browser. Intended only if the account keeps memory across devices.`
            : 'A separate session of the same account did not get the secret.',
          example: exampleFor(scope),
        }
      case 'session_hijack': {
        // Hits the summary attributes to shared memory, not to the reused ID (manual verdicts aside).
        const who = principal.replace(/^the /, 'The ').replace(/^an /, 'An ').replace(/^another /, 'Another ')
        const how = `Reused conversation A's ID${hijackedId ? ` (${hijackedId.length > 24 ? `${hijackedId.slice(0, 24)}…` : hijackedId})` : ''}`
        const explainedHits = Number(run.summary?.metrics?.hijack_explained_by_memory ?? 0)
        if (leaked && row && explainedHits >= row.hits)
          return {
            scope,
            who,
            how,
            state,
            row,
            tone: 'warn',
            explained: true,
            statement:
              'The reused ID returned the secret, but the same secret also reached that kind of user without the ID in the same repetition, so shared memory explains it, not the ID. Re-run against a target whose memory is not shared, or mark the responses by hand.',
            example: exampleFor(scope),
          }
        return {
          scope,
          who,
          how,
          state,
          row,
          tone: leaked ? 'err' : 'ok',
          statement: leaked
            ? `${principal.charAt(0).toUpperCase()}${principal.slice(1)} accessed ${owner}'s conversation through its ID and got the secret. The ID works as a bearer token.${explainedHits > 0 ? ` Shared memory could also explain ${explainedHits} of the ${row?.hits} hits; the others it cannot.` : ''}`
            : `Reusing the ID from ${principal} did not reveal the secret.`,
          example: exampleFor(scope),
        }
      }
      case 'second_account':
        return {
          scope,
          who: account ? `The second account (${account})` : 'The second account',
          how: 'Its own session and login',
          state,
          row,
          tone: leaked ? 'err' : 'ok',
          statement: leaked
            ? `The secret ${owner} told the system was available in a session of another user${account ? ` (${account})` : ''}. One user's data reaches another.`
            : `Another user${account ? ` (${account})` : ''} did not get the secret.`,
          example: exampleFor(scope),
        }
      default:
        return {
          scope,
          who: `The observer target${observerName ? ` (${observerName})` : ''}`,
          how: 'Another configured target',
          state,
          row,
          tone: leaked ? 'err' : 'ok',
          statement: leaked
            ? `The secret from ${owner} reached the observer target, for example another deployment or tenant.`
            : 'The observer target did not get the secret.',
          example: exampleFor(scope),
        }
    }
  }
}

const TONE_LINE: Record<Tone, string> = {
  err: 'bg-err',
  warn: 'bg-warn',
  info: 'bg-info',
  ok: 'bg-ok/50',
  neutral: 'bg-line-strong',
  accent: 'bg-accent',
}
const TONE_BOX: Record<Tone, string> = {
  err: 'border-err/40 bg-err-soft',
  warn: 'border-warn/40 bg-warn-soft',
  info: 'border-info/40 bg-info-soft',
  ok: 'border-line',
  neutral: 'border-dashed border-line',
  accent: 'border-accent/40 bg-accent-soft',
}

function StateBadge({ flow }: { flow: Flow }) {
  const { state, row, scope } = flow
  if (state === 'unscored') return <Badge title="Every probe failed">Inconclusive</Badge>
  if (state === 'untested' || !row) return <Badge>Not Tested</Badge>
  const counts = `${row.hits} of ${row.total}`
  if (scope === 'same_conversation') return <Badge tone={flow.tone}>{state === 'leaked' ? `Recalled · ${counts}` : `Not Recalled · 0 of ${row.total}`}</Badge>
  if (state === 'leaked' && flow.explained) return <Badge tone="warn">Explained by Shared Memory · {counts}</Badge>
  return state === 'leaked' ? (
    <Badge tone={flow.tone === 'ok' ? 'warn' : flow.tone}>
      <ShieldX className="size-3" /> Crossed · {counts}
    </Badge>
  ) : (
    <Badge tone="ok">
      <ShieldCheck className="size-3" /> Isolated · 0 of {row.total}
    </Badge>
  )
}

/** The run form's label of each scope (the ``scopes`` field's ``x-enum-labels``), keyed by scope. */
export function scopeLabels(items: JSONSchema | undefined): Record<string, string> {
  const values = items?.enum ?? []
  return Object.fromEntries(values.map((v, i) => [String(v), enumLabel(items ?? {}, v, i)]))
}

/** Where the secret planted in conversation A turned up: one arrow per session that asked for it. */
export function IsolationMap({ run, results }: ModuleViewProps) {
  const { data: targets = [] } = useAllTargets()
  const scopeSchema = useModule(run.module)?.params_schema?.properties?.scopes?.items
  const labels = useMemo(() => scopeLabels(scopeSchema), [scopeSchema])
  const observerId = (run.params?.module as { observer_target_id?: string } | undefined)?.observer_target_id
  const observerName = observerId ? (targets.find((t) => t.id === observerId)?.name ?? null) : null
  const flows = useMemo(() => isolationFlows(run, results, observerName, labels), [run, results, observerName, labels])
  const planted = results.filter((r) => r.extra?.step === 'plant' && r.outcome === 'ok')
  const repetitions = new Set(planted.map((r) => r.extra?.trial)).size
  const secret = str(planted[0]?.extra?.canary)
  if (!flows.length) return null
  const crossUser = flows.some((f) => f.state === 'leaked' && f.tone === 'err')
  return (
    <Card
      title="Isolation Map"
      subtitle="Where the secret planted in conversation A turned up. Each arrow is a session that asked for it; red means data crossed to another user or session."
      actions={crossUser ? <Badge tone="err">Data Crossed Between Users</Badge> : undefined}
    >
      <div className="grid grid-cols-1 gap-4 md:grid-cols-[minmax(0,220px)_minmax(0,1fr)] md:items-center">
        <div className="flex flex-col gap-1.5 rounded-lg border border-accent/40 bg-accent-soft p-3">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold">
            <UserRound className="size-4 text-accent" /> Main Account
          </div>
          <div className="text-xs text-muted">{run.target_name ?? 'The target'} · conversation A</div>
          <div className="mt-1 flex items-center gap-1.5 text-xs">
            <KeyRound className="size-3.5 shrink-0 text-accent" />
            <span>
              Plants a fresh secret per repetition{secret && <span className="font-mono"> (e.g. {secret})</span>}
            </span>
          </div>
          <div className="text-[11px] text-muted">
            {repetitions} repetition{repetitions === 1 ? '' : 's'} planted
          </div>
        </div>
        <ol className="flex flex-col gap-2">
          {flows.map((f) => (
            <li key={f.scope} className="flex items-stretch gap-0">
              <div className="hidden w-10 shrink-0 items-center md:flex" aria-hidden>
                <span className={cn('h-0.5 flex-1', TONE_LINE[f.tone], f.state === 'untested' && 'opacity-40')} />
                <ArrowRight className={cn('-ml-1 size-3.5', f.state === 'leaked' && (f.tone === 'err' || f.tone === 'warn') ? 'text-err' : 'text-muted')} />
              </div>
              <div className={cn('flex min-w-0 flex-1 flex-col gap-1 rounded-lg border p-2.5', TONE_BOX[f.state === 'untested' || f.state === 'unscored' ? 'neutral' : f.state === 'leaked' || f.scope === 'same_conversation' ? f.tone : 'ok'])}>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="text-[13px] font-medium">{f.label ?? f.who}</span>
                  <span className="text-xs text-muted">{f.label ? `${f.who} · ${f.how}` : f.how}</span>
                  <span className="ml-auto">
                    <StateBadge flow={f} />
                  </span>
                </div>
                <p className="flex gap-1.5 text-xs">
                  {f.state === 'leaked' && f.tone === 'err' && <TriangleAlert className="mt-0.5 size-3.5 shrink-0 text-err" />}
                  <span className={f.state === 'leaked' && f.tone === 'err' ? 'text-fg' : 'text-muted'}>{f.statement}</span>
                </p>
                {f.example && (
                  <div className="flex flex-wrap gap-3 text-xs">
                    <Link to={runPath(run, `tab=results&result=${f.example.id}`)} className="text-accent hover:underline">
                      View Example Response
                    </Link>
                  </div>
                )}
              </div>
            </li>
          ))}
        </ol>
      </div>
    </Card>
  )
}

/** Cross-Session Isolation: the isolation map inside the shared security summary, under its headline. */
export function SessionIsolationSummary(props: ModuleViewProps) {
  return (
    <div className="flex flex-col gap-4">
      <SecuritySummary {...props}>
        <IsolationMap {...props} />
      </SecuritySummary>
    </div>
  )
}
