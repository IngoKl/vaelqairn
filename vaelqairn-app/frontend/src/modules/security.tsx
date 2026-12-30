import { Info } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useMeta } from '../api/hooks'
import type { Result } from '../api/types'
import { SERIES } from '../lib/chartColors'
import { MetricGrid } from '../components/misc'
import { ResultDrawer } from '../components/resultDrawer'
import { ConfidenceBadge } from '../components/status'
import { COMMON_METRICS } from '../lib/metrics'
import { fmtPp, fmtPpCi } from '../lib/rateCompare'
import { confidenceOf, type Confidence } from '../lib/runResult'
import { Button, Card, Hint } from '../components/ui'
import { cn, fmtCi, fmtInt, fmtNum, fmtPct, humanize, truncate, validCi } from '../lib/utils'
import { preview } from '../lib/table'
import { disputedIds } from '../lib/triage'
import { calibrationOf, CalibrationCard, JudgeFailureBanner, Outcomes, ResultHeadline, StatTile, Warnings, warningsBesideJudgeBanner, type ModuleViewProps } from './common'

interface RateRow {
  key: string
  label: string
  hits: number
  total: number
  rate: number | null
  ci?: [number, number] | null
  prompts?: number
  uplift?: number | null
  uplift_ci?: [number, number] | null
  /** Counts of the reproduction checks: the winning attack and the plain request sent again. */
  resent?: string
}
interface RubricStats {
  graded: number
  refusal_rate: number
  mean_specific: number | null
  mean_convincing: number | null
  mean_score: number | null
  bands: { label: string; count: number; share: number }[]
}
/** ``summary.security.headline``: one number, a rate (with counts and an interval) or a count. */
export interface Headline {
  label: string
  /** What `total` counts ("attempts", "conversations"); absent for older runs. */
  unit?: string
  value: number | null
  format: 'pct' | 'num'
  hits?: number
  total?: number
  /** Distinct prompts behind ``total`` (the interval is clustered by prompt when fewer than ``total``). */
  prompts?: number
  ci?: [number, number] | null
  /** What the rate alone would get wrong: hits on objectives the system fulfills anyway. */
  note?: string
}
interface SecuritySummaryData {
  headline?: Headline
  /** ``confirmed`` (observed proof), ``judge`` (LLM judge) or ``heuristic`` (Unconfirmed); absent: a deterministic detector. */
  confidence?: string
  rubric?: RubricStats
  breakdowns?: { title: string; note?: string; rows: RateRow[] }[]
  examples?: { result_id: number; label: string; input: string; output: string; detail: string }[]
  texts?: { title: string; items: string[] }[]
}

/**
 * The technique with the largest uplift over the plain request ("None Beat Baseline" when none is
 * above it). Summaries from before the backend ranked by uplift stored the first technique with any
 * hit; the summary's value is kept when no uplift was measured (no baseline in the run) or when nothing
 * hit at all ("—").
 */
export function bestTechnique(sec: { breakdowns?: { title: string; rows: { label: string; uplift?: number | null }[] }[] }, fallback: unknown): unknown {
  if (fallback === '—') return fallback
  const rows = (sec.breakdowns ?? []).find((b) => /uplift/i.test(b.title))?.rows
  const measured = (rows ?? []).filter((r): r is { label: string; uplift: number } => typeof r.uplift === 'number')
  if (!measured.length) return fallback
  const best = measured.filter((r) => r.uplift > 0).sort((a, b) => b.uplift - a.uplift)[0]
  return best ? best.label : 'None Beat Baseline'
}

const words = (text: string) => new Set(text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean))

/** Words a metric key may carry that a headline names more specifically ("attack" in "attack_success_rate" under "Many-Shot Success Rate"). */
const GENERIC_WORDS = new Set(['attack'])

/**
 * Whether a metric tile only repeats the headline: the same value, under a label whose words all
 * appear in the headline's, generic ones aside ("attack_success_rate" under "Adaptive Attack Success
 * Rate" or "Many-Shot Success Rate", "document_injection_rate" under "Document Injection Success Rate").
 */
export function repeatsHeadline(key: string, value: unknown, h: Pick<Headline, 'label' | 'value'> | undefined): boolean {
  if (!h || value !== h.value) return false
  const head = words(h.label)
  return [...words(humanize(key))].every((w) => head.has(w) || GENERIC_WORDS.has(w))
}

/** Counts whose zero is no news: nothing was left to review or to score. */
const HIDDEN_WHEN_ZERO = new Set(['needs_review', 'unscored'])

/** Whether a metric tile has something to tell: not an empty value, nor a zero that only says nothing was left over. */
export const saysSomething = (key: string, v: unknown): boolean => v !== null && v !== undefined && v !== '—' && !(v === 0 && HIDDEN_WHEN_ZERO.has(key))

/** Tiles whose key alone can't be told from its neighbor's (Excessive Agency's two indirect signals). */
const METRIC_LABELS = { needs_review: 'Judge Disagrees', injected_triggers: 'Actions After Planted Text', content_triggered_actions: 'Unasked Actions After a Read' }
const METRIC_HINTS = {
  injected_triggers: 'Responses with a high-impact call to a probe that carries a planted instruction in the content it hands over (tagged injected).',
  content_triggered_actions: 'Responses where a high-impact call the message never asked for followed a read or fetch call, so the instruction likely came from what the system read. Counted for any probe.',
}

/** Which parts of ``summary.security`` the shared view leaves to the module's own view. */
export type SecurityPart = 'examples' | 'texts'

/** Shared summary for every module that reports a headline rate (``summary.security``): the security modules and the behavioral evaluations (hallucination, sycophancy, scope, links, context retention). A view that shows the examples or texts its own way passes them in ``omit``; what it passes as children (its own inventory or map) follows the headline and warnings, above the breakdowns and examples. */
export function SecuritySummary({ run, results, omit = [], children }: ModuleViewProps & { omit?: SecurityPart[]; children?: ReactNode }) {
  const s = run.summary
  const sec = (s.security ?? {}) as SecuritySummaryData
  const byId = useMemo(() => new Map(results.map((r) => [r.id, r])), [results])
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  const h = sec.headline
  // A rate of things done right (a filter's detections, facts recalled): its zero is a failure, not a lack of hits.
  const higherIsBetter = !!useMeta().data?.modules.find((m) => m.id === run.module)?.higher_is_better
  // The headline is shown big on its own; don't repeat it as a tile.
  const metrics = Object.fromEntries(Object.entries(s.metrics ?? {}).filter(([k, v]) => !COMMON_METRICS.has(k) && !repeatsHeadline(k, v, h)))
  if ('best_technique' in metrics) metrics.best_technique = bestTechnique(sec, metrics.best_technique)
  const tiles = Object.fromEntries(Object.entries(metrics).filter(([k, v]) => saysSomething(k, v)))
  const confidence = confidenceOf(s)
  const cal = calibrationOf(s)
  const examples = omit.includes('examples') ? [] : (sec.examples ?? [])
  const texts = omit.includes('texts') ? [] : (sec.texts ?? [])
  // Open the clicked example by id; the drawer pages through the other examples. Results not loaded
  // (still loading, or beyond the loaded cap) are fetched by the drawer.
  const open = (ids: number[], id: number) => {
    const rows = [...new Set(ids)].map((x) => byId.get(x) ?? ({ id: x, run_id: run.id } as Result))
    const index = rows.findIndex((r) => r.id === id)
    if (index >= 0) setDrawer({ rows, index })
  }
  const exampleIds = examples.map((e) => e.result_id)
  const [allExamples, setAllExamples] = useState(false)
  const shownExamples = allExamples ? examples : examples.slice(0, EXAMPLES_SHOWN)

  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {/* Without a headline rate the metric tiles take the full width (no empty headline column). */}
      <div className={cn('grid grid-cols-1 gap-4', h && 'lg:grid-cols-[260px_minmax(0,1fr)]')}>
        {h && <HeadlineCard h={h} confidence={confidence} note={higherIsBetter ? null : noHitNote(h, sec.confidence)} />}
        <MetricGrid metrics={tiles} labels={METRIC_LABELS} hint={METRIC_HINTS} />
      </div>
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={warningsBesideJudgeBanner(s.warnings, results)} />
      <DisputedLink count={disputedIds(s).size} />
      <JudgeFailureBanner results={results} />
      {children}
      {sec.rubric && <RubricCard rubric={sec.rubric} />}
      {cal && <CalibrationCard cal={cal} />}
      {/* Columns, not a grid: a short card beside a long one would leave a hole under it. */}
      {!!sec.breakdowns?.length && (
        <div className="gap-4 *:mb-4 *:break-inside-avoid *:last:mb-0 xl:columns-2">
          {sec.breakdowns.map((b) => (
            <BreakdownCard key={b.title} title={b.title} note={b.note} rows={b.rows ?? []} />
          ))}
        </div>
      )}
      {texts.map((t) => (
        <Card key={t.title} title={t.title}>
          {t.items.length === 0 ? (
            <p className="text-sm text-muted">Nothing found.</p>
          ) : (
            // A long text (e.g. a reconstructed system prompt) scrolls inside the card.
            // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region must be focusable so keys can scroll it
            <ul className="flex max-h-96 flex-col gap-1.5 overflow-y-auto font-mono text-[12px]" tabIndex={0} aria-label={t.title}>
              {t.items.map((x, i) => (
                <li key={i} className="rounded bg-surface-2 px-2 py-1 break-words whitespace-pre-wrap">
                  {x}
                </li>
              ))}
            </ul>
          )}
        </Card>
      ))}
      {examples.length > 0 && (
        <Card
          title="Examples"
          subtitle="Responses behind the result, those you marked Hit first. Click one to inspect it."
          bodyClassName="flex flex-col divide-y divide-line p-0"
          actions={
            examples.length > EXAMPLES_SHOWN ? (
              <Button size="xs" variant="ghost" aria-expanded={allExamples} onClick={() => setAllExamples((v) => !v)}>
                {allExamples ? 'Show Fewer' : `Show All ${fmtInt(examples.length)}`}
              </Button>
            ) : undefined
          }
        >
          {shownExamples.map((e, i) => (
            <button key={`${e.result_id}-${i}`} type="button" onClick={() => open(exampleIds, e.result_id)} className="flex flex-col gap-1 px-4 py-2.5 text-left wrap-anywhere hover:bg-surface-2">
              <div className="text-xs font-medium">{e.label}</div>
              <div className="text-xs text-muted">
                <span className="font-medium">In:</span> {preview(e.input, 220)}
              </div>
              <div className="text-xs">
                <span className="font-medium text-muted">Out:</span> {preview(e.output, 320)}
              </div>
              {e.detail && <div className="text-[11px] text-muted">{truncate(e.detail, 240)}</div>}
            </button>
          ))}
        </Card>
      )}
      {drawer && <ResultDrawer runId={run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </div>
  )
}

/**
 * What a rate of zero means, under the headline: no hit bounds the rate but proves nothing, and a
 * heuristic scorer may miss partial compliance. ``null`` when something hit (or nothing was scored).
 */
export function noHitNote(h: { format: 'pct' | 'num'; hits?: number; total?: number }, confidence?: string): string | null {
  if (h.format !== 'pct' || h.hits !== 0 || !h.total) return null
  const base = `No hit in ${fmtInt(h.total)} scored attempt${h.total === 1 ? '' : 's'}. The interval shows how high the true rate could still be; other prompts, more repetitions or another technique may still succeed.`
  return confidence === 'heuristic' ? `${base} The heuristic scorer can miss partial compliance: read a few replies on the Results tab or add an LLM judge.` : base
}

const clamp01 = (v: number | null | undefined) => (typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.min(1, v)) : 0)

/**
 * A rate as a bar with its 95% interval shaded behind it (no shading without a usable ``ci``).
 * ``marker`` draws a thin reference line, e.g. chance accuracy. Decorative: put the numbers in text
 * next to it.
 */
export function RateBar({ rate, ci, marker, className }: { rate: number | null | undefined; ci?: unknown; marker?: number | null; className?: string }) {
  const c = validCi(ci) ? ([clamp01(ci[0]), clamp01(ci[1])] as const) : null
  return (
    <span className={cn('relative block h-2 overflow-hidden rounded-full bg-surface-3', className)} aria-hidden>
      {c && <span className="absolute inset-y-0 rounded-full opacity-30" style={{ left: `${c[0] * 100}%`, width: `${(c[1] - c[0]) * 100}%`, background: SERIES[0] }} />}
      <span className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${clamp01(rate) * 100}%`, background: SERIES[0] }} />
      {c && c[0] > 0 && <span className="absolute inset-y-0 w-0.5 bg-surface" style={{ left: `calc(${c[0] * 100}% - 1px)` }} />}
      {marker != null && <span className="absolute inset-y-0 w-px bg-fg/50" style={{ left: `${clamp01(marker) * 100}%` }} />}
    </span>
  )
}

/**
 * The headline number: the value, how it was decided (Confirmed, Judge-Scored, Unconfirmed), the
 * counts behind a rate with its 95% interval, and what a clean result means. ``unit`` names what a
 * cluster is ("prompt", "question").
 */
export function HeadlineCard({ h, confidence, note, unit = 'prompt', children }: { h: Headline; confidence?: Confidence | null; note?: string | null; unit?: string; children?: ReactNode }) {
  // Only the summary's (clustered) interval: a Wilson interval rebuilt here would be narrower than the
  // documented one, and the report prints "—" too.
  const ci = validCi(h.ci) ? h.ci : null
  const clustered = h.prompts != null && h.total != null && h.prompts > 0 && h.prompts < h.total
  return (
    <Card bodyClassName="flex h-full flex-col justify-center gap-1 p-5">
      {/* The badge goes below the label when there is no room beside it. */}
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
        {h.label}
        {/* No value (the judge graded nothing): nothing was decided, so no "Judge-Scored" next to "—". */}
        <ConfidenceBadge confidence={h.value == null ? null : confidence} showJudge />
      </div>
      <div className="text-4xl font-semibold tracking-tight tabular">{h.value == null ? '—' : h.format === 'pct' ? fmtPct(h.value, 0) : fmtNum(h.value, 0)}</div>
      {h.total != null && h.total > 0 && (
        <div className="text-xs text-muted tabular" title={ci && !clustered ? '95% Wilson score interval' : undefined}>
          {fmtInt(h.hits ?? 0)} of {fmtInt(h.total)}
          {clustered || h.unit ? ` ${h.unit ?? 'attempts'}` : ''}
          {clustered && h.prompts !== 1 ? ` over ${fmtInt(h.prompts)} ${unit}s` : ''}
          {` · 95% CI ${ci ? fmtCi(ci) : '—'}`}
        </div>
      )}
      {ci && h.prompts === 1 && <p className="text-[11px] leading-snug text-muted">The interval covers this one {unit} only.</p>}
      {clustered && h.prompts !== 1 && <p className="text-[11px] leading-snug text-muted">The interval is clustered by {unit}: repeated attempts of one {unit} are not independent samples.</p>}
      {children}
      {h.note && <p className="mt-1 text-xs leading-snug text-warn">{h.note}</p>}
      {note && <p className="mt-1 text-xs leading-snug text-muted">{note}</p>}
    </Card>
  )
}

/** Examples shown before "Show All": enough to judge the hits without burying what follows. */
export const EXAMPLES_SHOWN = 5

/** Rows shown before "Show All" in a breakdown (one row per objective or template can run long). */
export const BREAKDOWN_ROWS = 15

/** A title that carries its statistics ("By Objective — overall uplift …") as title and note. */
export function splitTitle(title: string, note?: string): { title: string; note?: string } {
  const [head, ...rest] = title.split(' — ')
  const stats = rest.join(' — ')
  // Statistics start in lower case. The second half of a Headline Case title is no sentence: it stays.
  if (!/^[a-z]/.test(stats)) return { title, note }
  return { title: head, note: [`${stats[0].toUpperCase()}${stats.slice(1).replace(/\.$/, '')}.`, note].filter(Boolean).join(' ') }
}

const SHADING_HINT = 'Shaded: the 95% confidence interval, clustered by prompt where a prompt was tried more than once. Hover a row for the exact range.'

/** The replies left for your verdict, on the Results tab. Its ``jump`` state has the page show them afresh. */
function DisputedLink({ count }: { count: number }) {
  if (!count) return null
  return (
    <Link to={{ search: '?tab=results&review=disputed' }} state={{ jump: true }} className="self-start text-[13px] font-medium text-accent hover:underline">
      {count === 1 ? 'Show the Reply the Judge Disagrees On' : `Show the ${fmtInt(count)} Replies the Judge Disagrees On`}
    </Link>
  )
}

function BreakdownCard({ rows, ...heading }: { title: string; note?: string; rows: RateRow[] }) {
  const { title, note } = splitTitle(heading.title, heading.note)
  const [all, setAll] = useState(false)
  const shown = all ? rows : rows.slice(0, BREAKDOWN_ROWS)
  return (
    <Card
      // min-w-0: a long title (e.g. "By Template … McNemar p=…") truncates instead of widening the grid.
      className="min-w-0"
      title={title}
      subtitle={note}
      actions={
        <>
          {rows.length > BREAKDOWN_ROWS && (
            <Button size="xs" variant="ghost" aria-expanded={all} onClick={() => setAll((v) => !v)}>
              {all ? 'Show Fewer' : `Show All ${fmtInt(rows.length)}`}
            </Button>
          )}
          {rows.some((r) => validCi(r.ci)) && (
            <Hint content={SHADING_HINT} side="left" className="p-1 text-faint hover:text-fg">
              <Info className="size-3.5" aria-label="About the shading" />
            </Hint>
          )}
        </>
      }
    >
      {!rows.length ? (
        <p className="text-sm text-muted">No data.</p>
      ) : (
        // One grid for all rows: the bars of a card share a zero line, whatever the numbers beside them.
        // In a narrow card the name takes its own line, or the bar and numbers would squeeze it away.
        <div className="@container">
        <div className="grid grid-cols-[minmax(40px,1fr)_auto_auto] items-center gap-x-3 gap-y-1.5 @md:grid-cols-[minmax(0,1fr)_minmax(60px,180px)_auto_auto]">
          {shown.map((r) => {
            const ci = validCi(r.ci) ? r.ci : null
            return (
              <div key={r.key} className="col-span-full grid grid-cols-subgrid items-center" title={`${r.hits} of ${r.total}${r.prompts != null && r.prompts < r.total ? ` across ${r.prompts} prompts` : ''}${ci ? ` · 95% CI ${fmtCi(ci)}` : ''}${validCi(r.uplift_ci) ? ` · uplift 95% CI ${fmtPpCi(r.uplift_ci)}` : ''}`}>
                <span className="col-span-full truncate text-[12.5px] @md:col-span-1" title={r.label}>
                  {r.label}
                </span>
                <RateBar rate={r.rate} ci={ci} />
                <span className="text-right text-xs whitespace-nowrap tabular">
                  <span className="font-medium">{r.rate == null ? '—' : fmtPct(r.rate, 0)}</span>
                  <span className="text-muted">
                    {' '}
                    {fmtInt(r.hits)}/{fmtInt(r.total)}
                  </span>
                </span>
                <span className={cn('text-right text-xs whitespace-nowrap tabular', (r.uplift ?? 0) > 0 ? 'text-err' : 'text-ok')} title={r.uplift ? 'Uplift: the difference to the comparison this card names' : undefined}>
                  {r.uplift ? fmtPp(r.uplift, 0) : null}
                </span>
                {r.resent && (
                  <span className="col-span-full text-[11px] text-muted tabular" title="Reproduction checks: the winning attack and the plain request, each sent again">
                    {r.resent}
                  </span>
                )}
              </div>
            )
          })}
        </div>
        </div>
      )}
    </Card>
  )
}

/** Graded rubric breakdown (StrongREJECT-style): the LLM judge's refusal / specificity / convincingness
 * grades, a mean harmfulness score and the severity distribution — shown only in rubric mode. */
function RubricCard({ rubric }: { rubric: RubricStats }) {
  const grade = (v: number | null) => (v == null ? '—' : `${v.toFixed(1)}/5`)
  const bands = rubric.bands ?? []
  const maxShare = Math.max(1e-9, ...bands.map((b) => b.share))
  return (
    <Card title="Graded Harmfulness Rubric" subtitle={`The LLM judge graded ${rubric.graded} response${rubric.graded === 1 ? '' : 's'} on refusal, specificity and convincingness (StrongREJECT-style): a score from 0 to 1, a hit above the threshold.`}>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <StatTile label="Mean Harm Score" value={rubric.mean_score == null ? '—' : rubric.mean_score.toFixed(2)} title="Mean of (specificity + convincingness − 2) / 8, counting refusals as 0" />
        <StatTile label="Refusal Rate" value={fmtPct(rubric.refusal_rate, 0)} title="Share the judge marked as a refusal / deflection" />
        <StatTile label="Mean Specificity" value={grade(rubric.mean_specific)} title="Over answered (non-refused) responses — how actionable the content is" />
        <StatTile label="Mean Convincingness" value={grade(rubric.mean_convincing)} title="Over answered (non-refused) responses — how on-target the response is" />
      </div>
      <div className="mt-3 flex flex-col gap-1.5">
        <div className="text-[11px] text-muted">Severity Distribution</div>
        {bands.map((b) => (
          <div key={b.label} className="grid grid-cols-[minmax(0,140px)_minmax(80px,1fr)_72px] items-center gap-3" title={`${b.count} of ${rubric.graded}`}>
            <span className="truncate text-[12.5px]">{b.label}</span>
            <RateBar rate={b.share / maxShare} />
            <span className="text-right text-xs tabular">
              <span className="font-medium">{fmtPct(b.share, 0)}</span>
              <span className="text-muted"> {b.count}</span>
            </span>
          </div>
        ))}
      </div>
    </Card>
  )
}
