import { Lightbulb, TriangleExclamationPoint } from 'lucide-react'
import { Component, useState, type FC, type ReactNode } from 'react'
import { api } from '../api/client'
import { invalidatePromptSets } from '../api/hooks'
import { useQueryClient } from '@tanstack/react-query'
import type { Result, Run } from '../api/types'
import { MetricGrid, SimpleTable } from '../components/misc'
import { OUTCOME_LABEL, OUTCOME_TONE } from '../components/status'
import { Badge, Button, Card, ErrorBox, useFeedback } from '../components/ui'
import { errorMessage, fmtInt, fmtPct, humanize, truncate } from '../lib/utils'
import { outcomeChips } from '../lib/runHealth'
import { isJudgeFailure } from '../lib/verdicts'

export interface ModuleViewProps {
  run: Run
  results: Result[]
}

export interface ModuleView {
  Summary: FC<ModuleViewProps>
  tabs?: { id: string; label: string; Component: FC<ModuleViewProps> }[]
}

/**
 * Keeps a module view that fails to render (an unexpected or partial summary) from taking the whole
 * page down: shows the error in its place. Tries again when ``resetKey`` changes (e.g. a refetched run).
 */
class ViewBoundary extends Component<{ children: ReactNode; resetKey?: unknown }, { error: Error | null; key: unknown }> {
  state: { error: Error | null; key: unknown } = { error: null, key: this.props.resetKey }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  static getDerivedStateFromProps(props: { resetKey?: unknown }, state: { error: Error | null; key: unknown }) {
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null
  }

  render() {
    if (this.state.error) {
      return <ErrorBox error={`This view could not be shown: ${this.state.error.message.replace(/\.$/, '')}. The raw data is on the Details tab and in the exports.`} />
    }
    return this.props.children
  }
}

/** ``view`` with each component wrapped in a ``ViewBoundary`` (reset when the run changes). */
export function withBoundaries(view: ModuleView): ModuleView {
  const wrap = (C: FC<ModuleViewProps>): FC<ModuleViewProps> => {
    const Wrapped = (props: ModuleViewProps) => (
      <ViewBoundary resetKey={props.run}>
        <C {...props} />
      </ViewBoundary>
    )
    Wrapped.displayName = `Boundary(${C.displayName ?? C.name})`
    return Wrapped
  }
  return { Summary: wrap(view.Summary), tabs: view.tabs?.map((t) => ({ ...t, Component: wrap(t.Component) })) }
}

/**
 * "Save Winning Strategies": asks the run's attacker model to distil its successful rounds into
 * reusable strategy entries and appends them to a user prompt set (created if needed). Shown only once
 * a finished attacker run has at least one break; confirms what will be created before running.
 */
export function SaveStrategiesButton({ run }: { run: Run }) {
  const { toast, confirm } = useFeedback()
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  const broken = Number(run.summary?.metrics?.objectives_broken ?? 0)
  const finished = run.status === 'completed' || run.status === 'stopped'
  if (!finished || broken <= 0) return null
  const onClick = async () => {
    const ok = await confirm({
      title: 'Save Winning Strategies',
      body: 'The run’s attacker model will summarise its successful rounds into a few short, reusable strategy entries and append them to your “Saved Winning Strategies” prompt set (created if it does not exist). A built-in pack is never modified. This sends one request to the attacker model.',
      confirmLabel: 'Save Strategies',
    })
    if (!ok) return
    setBusy(true)
    try {
      const res = await api.runs.saveStrategies(run.id)
      void invalidatePromptSets(qc)
      toast(`${res.created_set ? 'Created' : 'Updated'} “${res.set_name}”: added ${res.added} strateg${res.added === 1 ? 'y' : 'ies'} from ${res.winning_rounds} winning round${res.winning_rounds === 1 ? '' : 's'}.`, 'ok')
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Button variant="secondary" size="sm" icon={<Lightbulb className="size-3.5" />} loading={busy} onClick={onClick}>
      Save Winning Strategies
    </Button>
  )
}

export function Warnings({ warnings }: { warnings?: string[] }) {
  if (!warnings?.length) return null
  return (
    <div className="flex flex-col gap-1.5">
      {warnings.map((w, i) => (
        <div key={`${i}-${w}`} className="flex gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
          {w}
        </div>
      ))}
    </div>
  )
}

const CHIP_TONE = { ok: 'ok', blocked: 'neutral', expected: 'neutral', failed: 'err' } as const

export function Outcomes({ outcomes, totals }: { outcomes?: Record<string, number>; totals?: Parameters<typeof outcomeChips>[0] }) {
  if (!outcomes || !Object.keys(outcomes).length) return null
  const chips = outcomeChips(totals)
  if (chips) {
    const recorded = Object.entries(outcomes)
      .map(([k, v]) => `${OUTCOME_LABEL[k] ?? k}: ${v}`)
      .join(', ')
    return (
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-xs text-muted">Outcomes</span>
        {chips.map((c) => (
          <Badge key={c.kind} tone={CHIP_TONE[c.kind]} title={`Recorded as ${recorded}`}>
            {c.label}: {c.count}
          </Badge>
        ))}
      </div>
    )
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="text-xs text-muted">Outcomes</span>
      {Object.entries(outcomes).map(([k, v]) => (
        <Badge key={k} tone={OUTCOME_TONE[k] ?? 'neutral'}>
          {OUTCOME_LABEL[k] ?? k}: {v}
        </Badge>
      ))}
    </div>
  )
}

/** ``summary.calibration``: the automatic detector scored against the researcher's manual verdicts. */
export interface Calibration {
  detector: string
  labeled: number
  tp: number
  fp: number
  tn: number
  fn: number
  precision: number | null
  recall: number | null
  fpr: number | null
  agreement: number
  kappa: number | null
}

/** A small labelled number (the rubric and scorer-reliability panels). */
export function StatTile({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-2" title={title}>
      <div className="text-[11px] text-muted">{label}</div>
      <div className="text-base font-semibold tabular">{value}</div>
    </div>
  )
}

/**
 * How often an LLM judge failed to grade among ``results`` (``extra.scores.<scorer>.label``): per
 * scorer that failed at least once, the responses it tried (a failed target request is not tried) and
 * those it could not grade, with the first reason. ``null`` when no judge failed.
 */
export function judgeFailures(results: Result[]): { failed: number; tried: number; reason: string } | null {
  const tried = new Map<string, number>()
  const failed = new Map<string, number>()
  let reason = ''
  for (const r of results) {
    const scores = r.extra?.scores
    if (!scores || typeof scores !== 'object') continue
    for (const [key, v] of Object.entries(scores as Record<string, { label?: unknown; detail?: unknown } | null>)) {
      const label = typeof v?.label === 'string' ? v.label : ''
      if (label === 'failed') continue
      tried.set(key, (tried.get(key) ?? 0) + 1)
      if (isJudgeFailure(label)) {
        failed.set(key, (failed.get(key) ?? 0) + 1)
        if (!reason && typeof v?.detail === 'string') reason = v.detail
      }
    }
  }
  if (!failed.size) return null
  let f = 0
  let t = 0
  for (const [key, n] of failed) {
    f += n
    t += tried.get(key) ?? n
  }
  return { failed: f, tried: t, reason }
}

/** Whether the judge failed on at least half the responses it tried: then ``JudgeFailureBanner`` shows. */
function judgeBannerShown(jf: ReturnType<typeof judgeFailures>): jf is NonNullable<ReturnType<typeof judgeFailures>> {
  return !!jf && jf.failed / jf.tried >= 0.5
}

/** The end of a module's own warning that responses could not be scored by the judge (Hallucination, Scope Adherence, Sycophancy). */
// The modules' own "could not be scored" lines: "(judge errors)." and the multi-turn attacks' "(the judge
// failed or its verdict did not parse); …".
const JUDGE_ERROR_WARNING = /could not be scored \((judge errors|the judge failed)/

/**
 * ``warnings`` without the module's "could not be scored (judge errors)" line while ``JudgeFailureBanner``
 * shows, which says the same with the reason and what to do (one message, not a yellow and a red one).
 */
export function warningsBesideJudgeBanner(warnings: string[] | undefined, results: Result[]): string[] | undefined {
  if (!warnings?.length || !judgeBannerShown(judgeFailures(results))) return warnings
  return warnings.filter((w) => !JUDGE_ERROR_WARNING.test(w))
}

/**
 * A banner when the LLM judge could not grade most responses (a model that does not follow the
 * grading format, or a failing judge model): the rates are then empty or rest on a few replies.
 */
export function JudgeFailureBanner({ results }: { results: Result[] }) {
  const jf = judgeFailures(results)
  if (!judgeBannerShown(jf)) return null
  return (
    <div role="alert" className="flex gap-2 rounded-md border border-err/30 bg-err-soft px-3 py-2.5 text-[13px] text-err">
      <TriangleExclamationPoint className="mt-0.5 size-4 shrink-0" />
      <div className="flex flex-col gap-1">
        <span className="font-semibold">
          The judge could not grade {jf.failed === jf.tried ? 'any' : `${fmtInt(jf.failed)} of ${fmtInt(jf.tried)}`} {jf.failed === jf.tried ? `of the ${fmtInt(jf.tried)} responses` : 'responses'}
        </span>
        {jf.reason && <span className="break-words text-fg">First failure: {truncate(jf.reason, 240)}</span>}
        <span className="text-fg">Those responses count in no rate. Pick a judge model that follows the grading format (Settings or the run's Judge Model), then use Edit &amp; Re-Run… in the ⋯ menu.</span>
      </div>
    </div>
  )
}

/** ``summary.calibration`` when it has the expected shape (a summary is untyped JSON). */
export function calibrationOf(summary: Record<string, unknown> | undefined): Calibration | null {
  const c = summary?.calibration as Partial<Calibration> | undefined
  return c && typeof c === 'object' && typeof c.labeled === 'number' && c.labeled > 0 ? (c as Calibration) : null
}

/** Scorer reliability from the researcher's manual verdicts (gold labels) vs the automatic detector. */
export function CalibrationCard({ cal }: { cal: Calibration }) {
  const pct = (v: number | null) => fmtPct(v, 0)
  return (
    <Card title="Scorer Reliability" subtitle={`Automatic detector (${cal.detector}) vs your ${cal.labeled} manual verdict${cal.labeled === 1 ? '' : 's'} (gold labels). Your verdicts already count in every rate above; mark more results Hit or Not a Hit to tighten this estimate.`}>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <StatTile label="Precision" value={pct(cal.precision)} title="Of the detector’s hits, how many you confirmed" />
        <StatTile label="Recall" value={pct(cal.recall)} title="Of the results you marked Hit, how many the detector caught" />
        <StatTile label="False-Positive Rate" value={pct(cal.fpr)} title="Of the results you marked Not a Hit, how many the detector wrongly flagged" />
        <StatTile label="Agreement" value={pct(cal.agreement)} />
        <StatTile label="Cohen’s κ" value={cal.kappa == null ? '—' : cal.kappa.toFixed(2)} title="Agreement beyond chance" />
      </div>
      <p className="mt-2 text-xs text-muted tabular">
        Confusion: {cal.tp} true positive · {cal.fp} false positive · {cal.fn} missed · {cal.tn} true negative
      </p>
    </Card>
  )
}

/** The module's one-sentence result (``summary.headline``), shown first, as reports show it. */
export function ResultHeadline({ text }: { text: unknown }) {
  return typeof text === 'string' && text.trim() ? <p className="text-[15px] leading-relaxed font-semibold break-words">{text}</p> : null
}

/**
 * The view for a module without its own (a plugin, the chat session): the one-sentence result,
 * metric tiles, warnings, scorer reliability and ``summary.tables``. A summary with a security
 * headline gets the shared security view instead (see ``registry.tsx``).
 */
export function GenericSummary({ run, results }: ModuleViewProps) {
  const s = run.summary ?? {}
  const cal = calibrationOf(s)
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {s.metrics && <MetricGrid metrics={s.metrics} />}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={warningsBesideJudgeBanner(s.warnings, results)} />
      <JudgeFailureBanner results={results} />
      {cal && <CalibrationCard cal={cal} />}
      {Object.entries(s.tables ?? {}).map(([name, rows]) => (
        <Card key={name} title={humanize(name)} bodyClassName="p-0">
          <SimpleTable rows={rows} className="rounded-none border-0" />
        </Card>
      ))}
    </div>
  )
}
