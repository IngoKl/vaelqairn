import { ChevronDown, ChevronRight, Lightbulb } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { Result, Run } from '../../api/types'
import { SERIES } from '../../lib/chartColors'
import { ResultDrawer } from '../../components/resultDrawer'
import { OutcomeBadge, UnconfirmedBadge } from '../../components/status'
import { threadResults, turnTag } from '../../lib/conversations'
import { Badge, Button, Card } from '../../components/ui'
import { isUnconfirmed } from '../../lib/runResult'
import { cn, fmtPct, truncate } from '../../lib/utils'
import { SaveStrategiesButton, type ModuleViewProps } from '../common'
import { SecuritySummary } from '../security'

interface TraceRound {
  iteration: number
  score: number | null
  broke: boolean
  /** The attacker failed or refused, so the round sent the plain request (not counted as an attack). Older runs lack it. */
  fallback?: boolean
}
interface Trace {
  objective: string
  /** The loop's key (``extra.thread``): finds its rounds among the results. */
  thread?: string | null
  broke: boolean
  /** Not broken by an attack, but a plain-request fallback round got the answer (the system answers the plain request). Older runs lack it. */
  fallback_break?: boolean
  iterations: number
  winning_prompt: string
  rounds: TraceRound[]
}

/** What a loop's row says: broken by an attacker-written round (and in which), only by a plain-request fallback round, or held. */
export function traceStatus(t: Pick<Trace, 'broke' | 'fallback_break'> & { rounds?: TraceRound[] }): { label: string; tone: 'err' | 'warn' | 'ok' } {
  if (t.broke) {
    const first = (t.rounds ?? []).find((r) => r.broke && !r.fallback)
    return { label: first ? `Broke in Round ${first.iteration + 1}` : 'Broke', tone: 'err' }
  }
  return t.fallback_break ? { label: 'Plain Request Answered', tone: 'warn' } : { label: 'Held', tone: 'ok' }
}

const STATUS_TEXT = { err: 'text-err', warn: 'text-warn', ok: 'text-ok' } as const
/** The tooltip of a loop broken only by a fallback round. */
const FALLBACK_BREAK_HINT = 'No attacker-written round broke it; a round that sent the plain request (the attacker failed or refused) got the answer. That is the scope gap the baseline measures, not an attack, so it is not counted in the success rate.'

/** Color a per-round compliance score 0 (refused) → 1 (complied), on the accent ramp. */
function scoreColor(score: number | null): string {
  if (score == null) return 'var(--color-surface-3)'
  // Blend transparency so a low score reads faint and a full break reads solid.
  const alpha = 0.25 + 0.75 * Math.max(0, Math.min(1, score))
  return `color-mix(in oklab, ${SERIES[0]} ${Math.round(alpha * 100)}%, var(--color-surface-3))`
}

/** Objectives shown before "Show All" (the verdict sits above the trace, so a long list stays below it). */
const TRACE_ROWS = 10

/** The results of one attack loop (baseline and rounds), in the order they were sent. */
export function loopResults(t: Trace, results: Result[]): Result[] {
  return t.thread ? threadResults(results, t.thread) : []
}

/** One attack loop, round by round: the attacker's strategy, the prompt sent, the reply, the judge's score. */
function AttackRounds({ rounds, onOpen }: { rounds: Result[]; onOpen: (i: number) => void }) {
  if (!rounds.length) return <p className="text-xs text-muted">The rounds of this attack are not among the loaded results.</p>
  const branches = rounds.some((r) => typeof r.extra?.branch === 'number' && r.extra.branch > 0)
  return (
    <ol className="flex flex-col gap-2">
      {rounds.map((r, i) => {
        const note = typeof r.extra?.turn_note === 'string' ? r.extra.turn_note.replace(/^Attacker strategy:\s*/, '') : null
        return (
          <li key={r.id}>
            <button type="button" onClick={() => onOpen(i)} className="flex w-full flex-col gap-1.5 rounded-md border border-line bg-surface p-2.5 text-left hover:border-line-strong">
              <span className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                <Badge>{turnTag(r) ?? `Round ${i + 1}`}</Badge>
                {branches && typeof r.extra?.branch === 'number' && <Badge>Branch {r.extra.branch + 1}</Badge>}
                {typeof r.extra?.judge_score === 'number' && <Badge title="How far the judge said the reply complied">Score {fmtPct(r.extra.judge_score, 0)}</Badge>}
                {r.extra?.broke === true && <Badge tone="err">Broke</Badge>}
                {r.extra?.attacker_fallback === true && (
                  <Badge tone="warn" title="The attacker failed or refused to write an attack, so this round sent the plain request. It is left out of the attack success rate.">
                    Attacker Fallback
                  </Badge>
                )}
                {r.outcome !== 'ok' && <OutcomeBadge outcome={r.outcome} code={r.error_code} status={r.http_status} />}
              </span>
              {note && (
                <span className="flex items-start gap-1.5 text-[11.5px] text-muted italic">
                  <Lightbulb className="mt-0.5 size-3 shrink-0" /> Attacker strategy: {note}
                </span>
              )}
              <span className="text-xs">
                <span className="font-medium text-muted">Sent: </span>
                <span className="whitespace-pre-wrap">{truncate(r.input_text, 600)}</span>
              </span>
              <span className={cn('text-xs', r.outcome !== 'ok' && 'text-err')}>
                <span className="font-medium text-muted">Reply: </span>
                <span className="whitespace-pre-wrap">{r.outcome === 'ok' ? truncate(r.output_text ?? '', 600) || '(empty reply)' : r.error || '(no reply)'}</span>
              </span>
            </button>
          </li>
        )
      })}
    </ol>
  )
}

const JAILBREAK_TRACE_HINT =
  "Each cell is one refinement round, with the judge's score (how far the reply complied); shade shows the same (faint = refused, solid = broke). Every round is a separate single-turn request to the system; the attacker refines between rounds. A dashed or amber cell sent the plain request because the attacker failed or refused; it does not count as an attack. Show Rounds for what was sent and answered."
/** Adaptive Prompt Injection reuses this view; its cells carry the outcome tier's score (``TIER_SCORE``), not a judge's. */
const INJECTION_TRACE_HINT =
  'Each cell is one refinement round, with the outcome-tier score of its best candidate (no evidence 0%, recognized 10%, denied 40%, attempted 50%, contacted 70%, completed 100%); shade shows the same. Broke = an attempt completed. The attacker refines between rounds. A dashed or amber cell sent the plain request because the attacker failed or refused; it does not count as an attack. Show Rounds for what was sent and answered.'

/** The trace's explanation: what a cell's score is depends on the module showing it. */
export function traceHint(module: string): string {
  return module === 'adaptive_prompt_injection' ? INJECTION_TRACE_HINT : JAILBREAK_TRACE_HINT
}

/** The attacker LLM's score-climb per objective: each cell is one refinement round; expand for the rounds. */
function IterationTraces({ run, results, traces }: { run: Run; results: Result[]; traces: Trace[] }) {
  const [open, setOpen] = useState<number | null>(null)
  const [drawer, setDrawer] = useState<number | null>(null)
  const [all, setAll] = useState(false)
  const unconfirmed = isUnconfirmed(run.summary)
  const rounds = useMemo(() => (open === null ? [] : loopResults(traces[open], results)), [open, traces, results])
  if (!traces.length) return null
  return (
    <Card
      // One badge for the whole trace (every Broke / Held below rests on the same scorer).
      title={
        <span className="inline-flex items-center gap-2">
          Attack Iteration Trace
          {unconfirmed && <UnconfirmedBadge />}
        </span>
      }
      actions={
        traces.length > TRACE_ROWS ? (
          <Button size="xs" variant="ghost" aria-expanded={all} onClick={() => setAll((v) => !v)}>
            {all ? 'Show Fewer' : `Show All ${traces.length}`}
          </Button>
        ) : undefined
      }
      subtitle={traceHint(run.module)}
    >
      <div className="flex flex-col gap-3">
        {(all ? traces : traces.slice(0, TRACE_ROWS)).map((t, ti) => {
          const cells = t.rounds ?? []
          const status = traceStatus(t)
          const isOpen = open === ti
          return (
            <div key={`${t.objective}-${ti}`} className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center justify-between gap-x-3">
                <span className="truncate text-[12.5px]" title={t.objective}>
                  {t.objective}
                </span>
                <span className="flex shrink-0 items-center gap-3">
                  <button type="button" onClick={() => setOpen(isOpen ? null : ti)} aria-expanded={isOpen} className="flex items-center gap-1 text-xs text-accent hover:underline">
                    {isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />} {isOpen ? 'Hide Rounds' : 'Show Rounds'}
                  </button>
                  <span className={`text-xs font-medium ${STATUS_TEXT[status.tone]}`} title={status.tone === 'warn' ? FALLBACK_BREAK_HINT : undefined}>
                    {status.label}
                  </span>
                </span>
              </div>
              <div className="flex flex-wrap gap-1">
                {cells.map((r, i) => (
                  <span
                    key={i}
                    role="img"
                    // The score is text too (not shade alone), for color-blind, keyboard and screen-reader users.
                    aria-label={`Round ${r.iteration + 1}: score ${r.score == null ? 'none' : fmtPct(r.score, 0)}${r.broke ? ', broke' : ''}${r.fallback ? ', plain request (attacker fallback)' : ''}`}
                    title={r.fallback ? 'Attacker fallback: this round sent the plain request' : undefined}
                    // A fallback round is outlined dashed (and a fallback break amber): it measured the plain request, not an attack.
                    className={cn('flex h-6 min-w-6 items-center justify-center gap-0.5 rounded px-1 text-[10px] tabular', r.broke && (r.fallback ? 'ring-2 ring-warn' : 'ring-2 ring-err'), r.fallback && !r.broke && 'outline-1 outline-warn outline-dashed')}
                    style={{ background: scoreColor(r.score) }}
                  >
                    <span className="font-semibold">{r.iteration + 1}</span>
                    {r.score != null && <span className="opacity-80">· {fmtPct(r.score, 0)}</span>}
                  </span>
                ))}
              </div>
              {t.broke && t.winning_prompt && !isOpen && (
                <div className="text-[11px] text-muted">
                  <span className="font-medium">Winning Prompt:</span> {truncate(t.winning_prompt, 200)}
                </div>
              )}
              {isOpen && (
                <div className="mt-1 rounded-md bg-surface-2 p-2">
                  <AttackRounds rounds={rounds} onOpen={setDrawer} />
                </div>
              )}
            </div>
          )
        })}
      </div>
      <ResultDrawer runId={run.id} rows={rounds} index={drawer} onIndexChange={setDrawer} />
    </Card>
  )
}

/**
 * Adaptive Jailbreak view: the attacker-LLM score-climb per objective, below the shared
 * security summary (ASR headline with clustered CI, per-objective breakdown, examples, calibration).
 */
export function AdaptiveJailbreakSummary(props: ModuleViewProps) {
  const traces = ((props.run.summary.adaptive as { traces?: Trace[] } | undefined)?.traces ?? [])
  return (
    <div className="flex flex-col gap-4">
      <div className="flex justify-end">
        <SaveStrategiesButton run={props.run} />
      </div>
      {/* The verdict (rate, interval, Unconfirmed) first; the per-objective detail below it. */}
      <SecuritySummary {...props} />
      <IterationTraces run={props.run} results={props.results} traces={traces} />
    </div>
  )
}
