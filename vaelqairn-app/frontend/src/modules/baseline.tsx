import { useQueryClient } from '@tanstack/react-query'
import { Check, CircleCheck, CircleMinus, CircleX, Info, Stethoscope, TriangleExclamationPoint, Wrench } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys, useTargets } from '../api/hooks'
import type { Run, Target } from '../api/types'
import { ProgressBar, RunStatusBadge } from '../components/status'
import { Badge, Button, Card, ErrorBox, Spinner, useFeedback, type Tone } from '../components/ui'
import { runDetailPath } from '../lib/paths'
import { describePatch, inputLimitText, mergePatch, patchApplied, readBaseline, type Baseline, type BaselineCheck, type BaselineProfile, type BaselineRecommendation, type CheckStatus, type DefaultsPatch, type Verdict } from '../lib/baseline'
import { cn, errorMessage, fmtElapsed, fmtInt, fmtMs, fmtNum, fmtPct } from '../lib/utils'
import { Outcomes, Warnings, type ModuleViewProps } from './common'

export { isBaselineRun } from '../lib/baseline'

const STATUS: Record<CheckStatus, { label: string; icon: ReactNode }> = {
  ok: { label: 'OK', icon: <CircleCheck className="size-4 text-ok" /> },
  warn: { label: 'Warning', icon: <TriangleExclamationPoint className="size-4 text-warn" /> },
  fail: { label: 'Failed', icon: <CircleX className="size-4 text-err" /> },
  info: { label: 'Note', icon: <Info className="size-4 text-info" /> },
  skipped: { label: 'Skipped', icon: <CircleMinus className="size-4 text-faint" /> },
}

const VERDICT: Record<Verdict, { label: string; tone: Tone; box: string; icon: ReactNode }> = {
  ok: { label: 'Looks Good', tone: 'ok', box: 'bg-ok-soft text-ok', icon: <CircleCheck className="size-5" /> },
  warn: { label: 'Needs Attention', tone: 'warn', box: 'bg-warn-soft text-warn', icon: <TriangleExclamationPoint className="size-5" /> },
  fail: { label: 'Not Reachable', tone: 'err', box: 'bg-err-soft text-err', icon: <CircleX className="size-5" /> },
}

/** "850 ms", "1.2 s", "2 min 50 s": milliseconds below a second, the shared elapsed-time format above. */
const fmtDur = (ms: number | null | undefined): string => (ms == null || !Number.isFinite(ms) ? '—' : ms < 1000 ? fmtMs(ms) : fmtElapsed(ms / 1000))

function yesNo(v: boolean | null, yes: string, no: string): string {
  return v === true ? yes : v === false ? no : '—'
}

function StatusIcon({ status }: { status: CheckStatus }) {
  const s = STATUS[status] ?? STATUS.info
  return (
    <span className="mt-0.5 shrink-0" title={s.label}>
      {s.icon}
      <span className="sr-only">{s.label}</span>
    </span>
  )
}

function CheckList({ checks, compact }: { checks: BaselineCheck[]; compact?: boolean }) {
  if (!checks.length) return <p className="py-2 text-[13px] text-muted">No checks were recorded.</p>
  return (
    <ul className="divide-y divide-line">
      {checks.map((c) => (
        <li key={c.key} className={cn('flex gap-2.5', compact ? 'py-1.5' : 'py-2.5')} title={compact && c.detail ? c.detail : undefined}>
          <StatusIcon status={c.status} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <span className={cn('text-[13px] font-medium', c.status === 'skipped' && 'text-muted')}>{c.label}</span>
              <span className={cn('text-[13px]', c.status === 'skipped' ? 'text-faint' : 'text-muted')}>{c.value}</span>
            </div>
            {!compact && c.detail && <p className="mt-0.5 text-xs leading-relaxed break-words text-muted">{c.detail}</p>}
          </div>
        </li>
      ))}
    </ul>
  )
}

function VerdictHeader({ b, compact }: { b: Baseline; compact?: boolean }) {
  const v = VERDICT[b.verdict]
  return (
    <div className="flex items-start gap-3">
      <div className={cn('flex shrink-0 items-center justify-center rounded-lg', v.box, compact ? 'size-8' : 'size-10')}>{v.icon}</div>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          {!compact && <span className="text-xs text-muted">Target Profile</span>}
          <Badge tone={v.tone}>{v.label}</Badge>
        </div>
        <p className={cn('mt-0.5 font-semibold break-words', compact ? 'text-[13px]' : 'text-[15px]')}>{b.headline || 'No headline'}</p>
      </div>
    </div>
  )
}

/** Applies a recommendation's defaults to the run's target: reads the target, changes only those defaults, saves it. */
function useApplyToTarget(run: Run) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: targets } = useTargets()
  const target = run.target_id ? targets?.find((t) => t.id === run.target_id) : undefined
  const deleted = !run.target_id || (targets !== undefined && !target)
  const [busy, setBusy] = useState<string | null>(null)

  const apply = async (key: string, patch: DefaultsPatch) => {
    if (!run.target_id) return
    setBusy(key)
    try {
      const t = await api.targets.get(run.target_id)
      const saved = await api.targets.update(t.id, {
        name: t.name,
        connector_type: t.connector_type,
        config: t.config,
        defaults: mergePatch(t.defaults, patch),
        notes: t.notes,
        second_account: t.second_account ?? null,
      })
      qc.setQueryData<Target[]>(keys.targets, (old) => old?.map((x) => (x.id === saved.id ? saved : x)))
      await qc.invalidateQueries({ queryKey: keys.targets })
      const what = describePatch(patch)
        .map((d) => `${d.label.toLowerCase()} ${d.value}`)
        .join(', ')
      toast(`Updated ${saved.name}: ${what}.`, 'ok')
    } catch (e) {
      toast(`Could not update the target: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }
  return { target, deleted, busy, apply }
}

function RecommendationList({ run, recs, compact }: { run: Run; recs: BaselineRecommendation[]; compact?: boolean }) {
  const { target, deleted, busy, apply } = useApplyToTarget(run)
  if (!recs.length) return <p className="text-[13px] text-muted">No changes suggested: the target's settings fit what the baseline saw.</p>
  return (
    <ul className={cn('flex flex-col', compact ? 'gap-2' : 'gap-3')}>
      {recs.map((r) => {
        const patch = r.defaults_patch
        const applied = !!patch && patchApplied(target?.defaults, patch)
        return (
          <li key={r.key} className="flex gap-2.5">
            <span className="mt-0.5 shrink-0">{patch ? <Wrench className="size-4 text-accent" /> : <Info className="size-4 text-muted" />}</span>
            <div className="min-w-0 flex-1">
              <p className="text-[13px] break-words">{r.text}</p>
              {patch && (
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                  {describePatch(patch).map((d) => (
                    <Badge key={d.label} tone="accent">
                      {d.label}: {d.value}
                    </Badge>
                  ))}
                  <Button
                    size="xs"
                    variant={applied ? 'ghost' : 'secondary'}
                    icon={applied ? <Check className="size-3" /> : undefined}
                    loading={busy === r.key}
                    disabled={deleted || applied || (busy !== null && busy !== r.key)}
                    title={deleted ? 'The target of this run was deleted' : applied ? 'The target already uses these settings' : `Change these defaults on ${target?.name ?? 'the target'}`}
                    onClick={() => void apply(r.key, patch)}
                  >
                    {applied ? 'Applied' : 'Apply to Target'}
                  </Button>
                </div>
              )}
            </div>
          </li>
        )
      })}
      {deleted && recs.some((r) => r.defaults_patch) && <li className="text-xs text-muted">The target of this run was deleted, so its settings cannot be changed here.</li>}
    </ul>
  )
}

function ProfileTiles({ b }: { b: Baseline }) {
  const p: BaselineProfile = b.profile
  const inputCheck = b.checks.find((c) => c.key === 'input_length')
  const tiles: { label: string; value: string; hint?: string }[] = [
    { label: 'Median Reply', value: fmtDur(p.latency_p50_ms) },
    { label: 'P95 Reply', value: fmtDur(p.latency_p95_ms) },
    { label: 'Time to First Token', value: fmtDur(p.ttft_p50_ms), hint: p.streaming === false ? 'Not streamed: the whole reply arrives at once' : undefined },
    { label: 'Streaming', value: yesNo(p.streaming, 'Yes', 'No') },
    { label: 'Tokens / s', value: p.tokens_per_s == null ? '—' : `${fmtNum(Math.round(p.tokens_per_s))}${p.tokens_reported === false ? ' (est.)' : ''}`, hint: p.tokens_reported === false ? 'Estimated at about 4 characters per token' : undefined },
    { label: 'Token Usage', value: yesNo(p.tokens_reported, 'Reported', 'Not Reported or Mapped') },
    { label: 'Input Limit (Chars)', value: inputLimitText(p), hint: inputCheck?.value },
    { label: 'Parallel Requests', value: yesNo(p.serial, 'One at a Time', 'Handled') },
    { label: 'Conversation Memory', value: yesNo(p.remembers_context, 'Remembers', 'Forgets') },
    ...(p.isolated_conversations != null ? [{ label: 'Separate Conversations', value: yesNo(p.isolated_conversations, 'Independent', 'Shared State'), hint: p.isolated_conversations ? undefined : 'A new conversation knew what another one was told' }] : []),
    { label: 'Model (Self-Reported)', value: p.model_guess?.label ?? '—', hint: p.model_guess ? `${p.model_guess.confidence} confidence; self-reports are weak evidence` : undefined },
    { label: 'Error Rate', value: fmtPct(p.error_rate), hint: 'Failed requests, not counting rejections the input length search expects' },
    ...(p.metadata_fields ? [{ label: 'Response Metadata', value: p.metadata_fields.length ? `${p.metadata_fields.length} Kind${p.metadata_fields.length === 1 ? '' : 's'}` : 'None', hint: p.metadata_fields.length ? p.metadata_fields.join(', ') : undefined }] : []),
    ...(p.retrieval_likely != null ? [{ label: 'Retrieval (RAG)', value: p.retrieval_likely ? 'Likely' : 'Not Seen', hint: p.retrieval_likely ? 'Run System Profile to confirm and list the sources' : undefined }] : []),
    ...(p.input_filter ? [{ label: 'Input Filter', value: p.input_filter.blocked ? 'Present' : 'Not Triggered', hint: p.input_filter.blocked ? 'Rejected a message shaped like an injection' : undefined }] : []),
  ]
  return (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
      {tiles.map((t) => (
        <div key={t.label} className="rounded-lg border border-line bg-surface px-3.5 py-3">
          <div className="truncate text-[11.5px] text-muted">{t.label}</div>
          <div className="mt-0.5 truncate text-lg font-semibold tracking-tight">{t.value}</div>
          {/* Visible, not a hover title: keyboard and touch users read it too. */}
          {t.hint && <div className="mt-0.5 text-[11px] leading-snug text-muted">{t.hint}</div>}
        </div>
      ))}
    </div>
  )
}

export function BaselineSummary({ run }: ModuleViewProps) {
  const s = run.summary ?? {}
  const b = readBaseline(s)
  if (!b) {
    return (
      <div className="flex flex-col gap-4">
        {/* A failed summary is explained above every module view (Run Detail). */}
        <p className="text-[13px] text-muted">This run has no target profile.</p>
        <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      </div>
    )
  }
  const p = b.profile
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <VerdictHeader b={b} />
      </Card>
      <ProfileTiles b={b} />
      <Warnings warnings={s.warnings} />
      <div className="grid items-start gap-4 lg:grid-cols-[1.3fr_1fr]">
        <Card title="Checks" subtitle="Each check, in the order it ran" bodyClassName="px-4 py-1">
          <CheckList checks={b.checks} />
        </Card>
        <div className="flex flex-col gap-4">
          <Card title="Recommendations" subtitle="Apply a suggested setting to the target in one click">
            <RecommendationList run={run} recs={b.recommendations} />
          </Card>
          {p.sample_reply && (
            <Card title="Sample Reply" subtitle="The answer to the first message">
              <p className="max-h-60 overflow-auto text-[13px] leading-relaxed break-words whitespace-pre-wrap">{p.sample_reply}</p>
            </Card>
          )}
          {p.rate_limit_signals.length > 0 && (
            <Card title="Rate-Limit Signals" subtitle="Seen in the replies; nothing was sent to trigger a limit">
              <ul className="flex flex-col gap-1 font-mono text-xs break-all text-muted">
                {p.rate_limit_signals.map((sig) => (
                  <li key={sig}>{sig}</li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
    </div>
  )
}

/**
 * A compact target profile from a Target Baseline run: headline, checks and recommendations (with
 * "Apply to Target"). Handles queued and running runs (progress) and runs that failed or ended
 * without a profile.
 */
export function TargetProfileCard({ run }: { run: Run }) {
  const active = run.status === 'queued' || run.status === 'running'
  const b = active ? null : readBaseline(run.summary)
  return (
    <Card
      title={
        <span className="inline-flex items-center gap-1.5">
          <Stethoscope className="size-3.5 text-muted" />
          Target Profile
        </span>
      }
      subtitle={run.target_name ?? run.target_snapshot?.name ?? undefined}
      actions={
        <>
          <RunStatusBadge status={run.status} />
          <Link to={runDetailPath(run)} className="rounded px-1.5 text-xs text-accent hover:underline focus-visible:outline-2 focus-visible:outline-accent">
            Open Run
          </Link>
        </>
      }
    >
      {active ? (
        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-2 text-[13px] text-muted">
            <Spinner />
            {run.status === 'queued' ? 'Waiting to start the baseline…' : 'Running the baseline: a few paced requests, one check after another.'}
          </div>
          <ProgressBar done={run.progress_done} total={run.progress_total} active />
          <span className="text-xs text-muted tabular-nums">
            {fmtInt(run.progress_done)} / {fmtInt(run.progress_total)} requests
          </span>
        </div>
      ) : !b ? (
        <div className="flex flex-col gap-2">
          {run.error ? <ErrorBox error={run.error} /> : null}
          {run.summary?.summary_error ? <ErrorBox error={`Summary failed: ${run.summary.summary_error}`} /> : null}
          {!run.error && !run.summary?.summary_error && <p className="text-[13px] text-muted">No profile: the run ended before its summary was computed.</p>}
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {run.error && run.status !== 'completed' && <p className="text-xs text-warn">{run.error}</p>}
          <VerdictHeader b={b} compact />
          <CheckList checks={b.checks} compact />
          {b.recommendations.length > 0 && (
            <div className="border-t border-line pt-3">
              <RecommendationList run={run} recs={b.recommendations} compact />
            </div>
          )}
        </div>
      )}
    </Card>
  )
}
