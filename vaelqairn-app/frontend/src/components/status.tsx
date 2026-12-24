import { CircleCheck, CircleX, Clock, LoaderCircle, Ban, TriangleExclamationPoint, Square } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import type { Run, RunStatus } from '../api/types'
import { secondsLeft, timeLeftText } from '../lib/eta'
import { failedShareText, runBlocked, runFailure, shareText } from '../lib/runHealth'
import type { Confidence } from '../lib/runResult'
import { cn, headline, fmtInt } from '../lib/utils'
import { Badge, Hint, type Tone } from './ui'

const RUN: Record<RunStatus, { tone: Tone; label: string; icon: ReactNode }> = {
  queued: { tone: 'neutral', label: 'Queued', icon: <Clock className="size-3" /> },
  running: { tone: 'accent', label: 'Running', icon: <LoaderCircle className="size-3 animate-spin" /> },
  completed: { tone: 'ok', label: 'Completed', icon: <CircleCheck className="size-3" /> },
  failed: { tone: 'err', label: 'Failed', icon: <CircleX className="size-3" /> },
  cancelled: { tone: 'neutral', label: 'Cancelled', icon: <Ban className="size-3" /> },
  stopped: { tone: 'warn', label: 'Stopped at Cap', icon: <Square className="size-3" /> },
  interrupted: { tone: 'warn', label: 'Interrupted', icon: <TriangleExclamationPoint className="size-3" /> },
}

const STOPPED_BY_BREAKER = { tone: 'err' as const, label: 'Stopped After Failures', icon: <CircleX className="size-3" /> }

export const RUN_STATUSES = Object.keys(RUN) as RunStatus[]

/** The label of a run status in filters: the badge label, so filters and badges agree. ``stopped``
 * covers two badges (the safety cap and the failure breaker), so its filter names both. */
export function runStatusLabel(status: string): string {
  if (status === 'stopped') return 'Stopped (Cap or Failures)'
  return RUN[status as RunStatus]?.label ?? headline(status.replace(/_/g, ' '))
}

/** Error text of a run the failure breaker stopped (run option ``stop_after_failures``); the safety
 * cap uses the same ``stopped`` status. */
const BREAKER_PREFIX = 'Stopped after'

/** Why a ``stopped`` run stopped: the safety cap, or the failure breaker (identical failures in a row). */
export function stopCause(run: { status: string; error?: string | null }): 'cap' | 'breaker' | null {
  if (run.status !== 'stopped') return null
  return run.error?.startsWith(BREAKER_PREFIX) ? 'breaker' : 'cap'
}

export function RunStatusBadge({ status, error }: { status: RunStatus; error?: string | null }) {
  // A status this UI doesn't know (newer backend): show it as is rather than as "Queued".
  const known = stopCause({ status, error }) === 'breaker' ? STOPPED_BY_BREAKER : RUN[status]
  const s = known ?? { tone: 'neutral' as const, label: runStatusLabel(status), icon: null }
  return (
    <Badge tone={s.tone}>
      {s.icon}
      {s.label}
    </Badge>
  )
}

/** Why a rate or verdict is marked Unconfirmed (shared by every place that shows the badge). */
export const UNCONFIRMED_HINT =
  'Scored by a heuristic without an LLM judge (refusal phrases, abstention phrases, answer keys or text patterns, depending on the module). Treat it as unconfirmed: set an LLM judge (per run, or a default in Settings) or mark results Hit / Not a Hit by hand.'

/** The marker for heuristic-only evidence (``confidence: "heuristic"``); its explanation opens on hover, focus or tap. */
export function UnconfirmedBadge({ hint = UNCONFIRMED_HINT, className }: { hint?: ReactNode; className?: string }) {
  return (
    <Hint content={hint} className={className}>
      <span className="rounded bg-warn-soft px-1.5 py-0.5 text-[10px] font-semibold tracking-wide whitespace-nowrap text-warn uppercase">Unconfirmed</span>
    </Hint>
  )
}

const CONFIRMED_HINT = 'Proven by an observed effect, not inferred from the wording: an out-of-band beacon callback, an executed tool result or a captured side effect.'
const JUDGE_HINT = 'Decided by the LLM judge. A judge can still err: check a few examples on the Results tab.'

/**
 * The marker for how sure a headline is: Confirmed (observed proof), Judge-Scored (only with
 * ``showJudge``; lists leave it out), Unconfirmed (heuristic); nothing for a deterministic detector.
 */
export function ConfidenceBadge({ confidence, showJudge, className }: { confidence: Confidence | null | undefined; showJudge?: boolean; className?: string }) {
  if (confidence === 'heuristic') return <UnconfirmedBadge className={className} />
  if (confidence === 'confirmed')
    return (
      <Hint content={CONFIRMED_HINT} className={className}>
        <span className="rounded bg-ok-soft px-1.5 py-0.5 text-[10px] font-semibold tracking-wide whitespace-nowrap text-ok uppercase">Confirmed</span>
      </Hint>
    )
  if (confidence === 'judge' && showJudge)
    return (
      <Hint content={JUDGE_HINT} className={className}>
        <span className="rounded bg-surface-3 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide whitespace-nowrap text-muted uppercase">Judge-Scored</span>
      </Hint>
    )
  return null
}

export const OUTCOME_TONE: Record<string, Tone> = {
  ok: 'ok',
  app_error: 'warn',
  http_error: 'err',
  rate_limited: 'info',
  timeout: 'err',
  network_error: 'err',
  error: 'err',
}

export const OUTCOME_LABEL: Record<string, string> = {
  ok: 'OK',
  app_error: 'App Error',
  http_error: 'HTTP Error',
  rate_limited: 'Rate Limited',
  timeout: 'Timeout',
  network_error: 'Network Error',
  error: 'Error',
}

/** ``outcome`` is an ``Outcome``, or one a newer backend added (shown as is). */
export function OutcomeBadge({ outcome, code, status, className }: { outcome: string; code?: string | null; status?: number | null; className?: string }) {
  const title = [OUTCOME_LABEL[outcome] ?? outcome, status ? `HTTP ${status}` : '', code ?? ''].filter(Boolean).join(' · ')
  return (
    <Badge tone={OUTCOME_TONE[outcome] ?? 'neutral'} className={cn('max-w-full', className)} title={title}>
      <span className="truncate">{outcome === 'ok' ? 'OK' : code || OUTCOME_LABEL[outcome] || outcome}</span>
      {outcome !== 'ok' && status ? <span className="opacity-70">{status}</span> : null}
    </Badge>
  )
}

export function ProgressBar({ done, total, active, label = 'Run progress' }: { done: number; total: number; active?: boolean; label?: string }) {
  const pct = total > 0 ? Math.min(100, (done / total) * 100) : active ? 5 : 100
  return (
    <div
      role="progressbar"
      aria-label={label}
      // Without a known total the bar only says "working": no value, so assistive tech reads it as busy.
      {...(total > 0 ? { 'aria-valuemin': 0, 'aria-valuemax': total, 'aria-valuenow': Math.min(done, total), 'aria-valuetext': `${done.toLocaleString()} of ${total.toLocaleString()}` } : {})}
      className="h-1.5 w-full overflow-hidden rounded-full bg-surface-3"
    >
      <div className={cn('h-full rounded-full bg-accent transition-[width] duration-300', active && 'animate-soft-pulse')} style={{ width: `${pct}%` }} />
    </div>
  )
}

/**
 * Infrastructure failures of a run: "All Failed" when a completed run, or one that stopped on its own,
 * got no reply at all, else the
 * failed share. Rejections by the application are a defence, not a failure: a run without
 * infrastructure failures shows their share as "Blocked" instead; otherwise the tooltip names them.
 */
export function RunFailureBadge({ run }: { run: Pick<Run, 'status' | 'summary'> & { module?: string } }) {
  const f = runFailure(run)
  const b = runBlocked(run)
  const blockedText = b ? `${fmtInt(b.blocked)} of ${fmtInt(b.total)} ${b.total === 1 ? 'request was' : 'requests were'} rejected by the application (blocked, not failed)` : ''
  if (!f) {
    if (!b) return null
    return (
      <Badge tone="neutral" title={blockedText}>
        <Ban className="size-3" />
        {shareText(b.blocked, b.total)} Blocked
      </Badge>
    )
  }
  const notCounted = [
    f.expected ? `${fmtInt(f.expected)} expected ${f.expected === 1 ? 'rejection' : 'rejections'}, e.g. over-long test messages` : '',
    f.blocked ? `${fmtInt(f.blocked)} blocked by the application` : '',
  ].filter(Boolean)
  const title = `${fmtInt(f.failed)} of ${fmtInt(f.total)} requests failed${notCounted.length ? `, not counting ${notCounted.join(' or ')}` : ''}`
  if (f.kind === 'all')
    return (
      <Badge tone="err" title={`${title}: is the target reachable?`}>
        <CircleX className="size-3" />
        All Failed
      </Badge>
    )
  return (
    <Badge tone="warn" title={title}>
      <TriangleExclamationPoint className="size-3" />
      {failedShareText(f)} Failed
    </Badge>
  )
}

/** "about 4 min left" for a running run; nothing until its pace says something. */
export function TimeLeft({ run, className }: { run: Run; className?: string }) {
  const [now, setNow] = useState(() => Date.now())
  const running = run.status === 'running'
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => setNow(Date.now()), 5000)
    return () => clearInterval(t)
  }, [running])
  const seconds = secondsLeft(run, now)
  if (seconds === null) return null
  // Some modules stop as soon as they reach their goal, and their estimate says so.
  const upperBound = !!run.params?.launch_warnings?.some((w) => w.includes('upper bound'))
  return <span className={className}>{timeLeftText(seconds, upperBound)}</span>
}
