import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { GitCompare } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useAllRuns, useMeta } from '../api/hooks'
import type { CompareCell, CompareFilter, CompareRow, RateCompareRun, Result, Run } from '../api/types'
import { DataTable, type Column } from '../components/DataTable'
import { DiffView } from '../components/DiffView'
import { Crumbs, Page } from '../components/Layout'
import { useCurrentProject } from '../components/projectScope'
import { ResultDrawer, resultStub } from '../components/resultDrawer'
import { ComparisonList, TargetMatrixView } from '../components/targetMatrix'
import { ConfidenceBadge, OutcomeBadge, RunStatusBadge, runStatusLabel } from '../components/status'
import { Badge, Button, Card, Dialog, EmptyState, ErrorBox, Loading, Select, Th } from '../components/ui'
import { fmtMetric } from '../lib/metrics'
import { projectPath, runDetailPath } from '../lib/paths'
import { changeVerdict, comparableFirst, fmtPp, fmtPpCi, VERDICT_LABEL } from '../lib/rateCompare'
import { BUILT_IN_PACK_HINT, missingRunId, promptSetCell } from '../lib/runSet'
import { mixedScoring } from '../lib/runHealth'
import { surfacePairings } from '../lib/surfaces'
import { useOnChange } from '../lib/useOnChange'
import { withDistinctNames } from '../lib/runName'
import { cn, errorMessage, fmtCi, fmtInt, fmtMs, fmtPct, fmtRelative, fmtTime, humanize, plural } from '../lib/utils'

interface Picked { runId: string; cell: CompareCell; label: string }

/**
 * A compare cell as a partial result for the drawer. ``started_at`` stays empty, so the drawer
 * waits for the full result it fetches by id (``row.input`` may be the template, not what was sent).
 */
function cellToResult(c: CompareCell, row: CompareRow, runId: string): Result {
  return resultStub({ ...c, run_id: runId, input_text: row.input, prompt_index: row.prompt_index, turn_index: row.turn_index })
}

export function ComparePage() {
  const project = useCurrentProject()
  const [sp, setSp] = useSearchParams()
  const ids = (sp.get('ids') ?? '').split(',').filter(Boolean)
  const align = sp.get('align') ?? 'prompt'
  const group = sp.get('group')
  const [picking, setPicking] = useState(ids.length < 2)
  // Leaving a group's matrix for one of its comparisons: the runs are chosen, the picker is not needed.
  useOnChange(group, () => setPicking(ids.length < 2))
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(sp)
    if (v) next.set(k, v)
    else next.delete(k)
    setSp(next, { replace: true })
  }
  const crumbs = [{ label: project.name, to: projectPath(project.id) }]
  if (group)
    return (
      <Page
        wide
        title="Compare Targets"
        docTitle={`Compare Targets · ${project.name}`}
        breadcrumb={<Crumbs items={[...crumbs, { label: 'Compare', to: projectPath(project.id, 'compare') }, { label: 'Targets' }]} />}
        subtitle="One assessment on several targets, side by side."
      >
        <TargetMatrixView group={group} reference={sp.get('reference') ?? ''} onReference={(id) => set('reference', id)} projectId={project.id} />
      </Page>
    )
  return (
    <Page
      wide
      title="Compare Runs"
      docTitle={`Compare · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Compare' }]} />}
      subtitle="Line up responses from several runs of this project — e.g. the same prompt set against different systems, variable values or system versions."
      actions={
        ids.length > 0 && (
          <>
            <Select className="w-56" aria-label="Align rows" value={align} onChange={(e) => set('align', e.target.value)} title="How rows are matched across runs">
              <option value="prompt">Align by Prompt</option>
              <option value="case">Align by Prompt + Variables</option>
              <option value="input">Align by Exact Input Text</option>
            </Select>
            <Button icon={<GitCompare className="size-3.5" />} onClick={() => setPicking(!picking)}>
              {picking ? 'Hide Run Picker' : 'Change Runs'}
            </Button>
          </>
        )
      }
    >
      {ids.length === 0 && <ComparisonList projectId={project.id} />}
      {picking && <RunPicker projectId={project.id} ids={ids} onChange={(next) => set('ids', next.join(','))} />}
      {ids.length > 1 ? (
        <Comparison key={ids.join(',')} ids={ids} align={align} onRemove={(id) => set('ids', ids.filter((x) => x !== id).join(','))} />
      ) : (
        !picking && (
          <EmptyState
            title={ids.length ? 'Choose One More Run' : 'Choose Runs to Compare'}
            action={
              <Button icon={<GitCompare className="size-3.5" />} onClick={() => setPicking(true)}>
                Choose Runs
              </Button>
            }
          >
            A comparison lines up the responses of at least two runs.
          </EmptyState>
        )
      )}
    </Page>
  )
}

function RunPicker({ projectId, ids, onChange }: { projectId: string; ids: string[]; onChange: (ids: string[]) => void }) {
  const { data, error } = useAllRuns({ project_id: projectId })
  const { data: meta } = useMeta()
  const selected = new Set<string | number>(ids)
  // The runs picked when the picker opened, then their module (and prompt set): those line up. The
  // order stays put while ticking, so rows don't jump under the pointer.
  const [anchor] = useState(ids)
  const rows = comparableFirst(data?.items ?? [], anchor)
  const columns: Column<Run>[] = [
    { id: 'name', header: 'Run', value: (r) => r.name, grow: true, width: 280 },
    { id: 'module', header: 'Module', value: (r) => meta?.modules.find((m) => m.id === r.module)?.name ?? r.module, width: 130 },
    { id: 'status', header: 'Status', value: (r) => r.status, width: 190, cell: (r) => <RunStatusBadge status={r.status} error={r.error} /> },
    { id: 'target', header: 'Target', value: (r) => r.target_name, width: 160 },
    {
      id: 'set',
      header: 'Prompt Set',
      value: (r) => r.prompt_set_name,
      width: 160,
      cell: (r) => {
        const set = promptSetCell(r.prompt_set_name, !!meta?.modules.find((m) => m.id === r.module)?.pack)
        return set.builtIn ? (
          <span className="text-muted" title={BUILT_IN_PACK_HINT}>
            {set.text}
          </span>
        ) : (
          set.text
        )
      },
    },
    { id: 'created', header: 'Created', value: (r) => r.created_at, width: 120, cell: (r) => fmtRelative(r.created_at) },
  ]
  return (
    <Card title="Select Runs" subtitle={ids.length >= 2 ? `${ids.length} selected` : `${ids.length} selected: tick at least two runs to line up their responses`} className="mb-4" bodyClassName="p-3">
      <DataTable rows={rows} columns={columns} rowKey={(r) => r.id} selectable selected={selected} onSelectedChange={(s) => onChange(Array.from(s).map(String))} height="300px" searchPlaceholder="Search runs…" emptyMessage={error ? `Could not load the runs: ${errorMessage(error)}` : 'This project has no runs yet.'} storageKey="compare-picker" ariaLabel="Runs to compare" keepHiddenSelection />
    </Card>
  )
}

/** A column headed by a run's name: as written, and wrapped, unlike a column label. */
const NAME_HEAD = 'min-w-36 align-top tracking-normal whitespace-normal text-fg normal-case'
const VERDICT_TONE = { lower: 'ok', higher: 'err', unclear: 'neutral', unknown: 'neutral' } as const
/** ``higherIsBetter``: the module's rate is a share of things done right (``ModuleInfo.higher_is_better``), so higher is the improvement. */
const verdictTone = (verdict: keyof typeof VERDICT_TONE, higherIsBetter: boolean) =>
  higherIsBetter && (verdict === 'higher' || verdict === 'lower') ? (verdict === 'higher' ? 'ok' : 'err') : VERDICT_TONE[verdict]

/** A rate and its interval in one cell, e.g. ``40.0%`` over ``21–62%``. */
function RateCell({ rate, ci }: { rate: number | null | undefined; ci?: [number, number] | null }) {
  return (
    <>
      <div className="tabular">{fmtPct(rate)}</div>
      {ci && <div className="text-[11px] text-muted tabular">{fmtCi(ci)}</div>}
    </>
  )
}

/**
 * How much each run's rates moved against a baseline run, with intervals: the measured version of
 * "the guard helped" or "the adaptive attacker beat the static one" (``GET /compare/rates``).
 */
function RateComparison({ runs }: { runs: Run[] }) {
  const { data: meta } = useMeta()
  const higherIsBetter = (module: string) => !!meta?.modules.find((m) => m.id === module)?.higher_is_better
  const ids = runs.map((r) => r.id)
  const [baseline, setBaseline] = useState(ids[0])
  // Under ``['compare']``, so verdicts set in the result drawer (which invalidate it) refresh the rates.
  // Another baseline: the card stays (with the menu that has the focus) until its rates are there.
  const { data, error } = useQuery({ queryKey: keys.compareRates(ids, baseline), queryFn: () => api.compareRates(ids, baseline), placeholderData: keepPreviousData })
  if (error) return <ErrorBox error={error} />
  if (!data) return null
  const byId = new Map(data.runs.map((r) => [r.run_id, r]))
  const rows = runs.map((r) => ({ run: r, rates: byId.get(r.id) })).filter((x): x is { run: Run; rates: RateCompareRun } => !!x.rates)
  const anyHeadline = rows.some((x) => x.rates.headline)
  const tierKeys = Array.from(new Set(rows.flatMap((x) => x.rates.tiers.map((t) => t.key))))
  const tierLabel = (k: string) => rows.flatMap((x) => x.rates.tiers).find((t) => t.key === k)?.label ?? humanize(k)
  const anyUtility = rows.some((x) => x.rates.utility)
  const anyGuards = rows.some((x) => x.rates.guards_on)
  const anyPaired = rows.some((x) => x.rates.vs_baseline?.completed_paired)
  if (runs.length < 2 || (!anyHeadline && !tierKeys.length && !anyUtility)) return null
  const versions = mixedScoring(runs)
  // The headline row is labeled with the baseline's measure; runs of another module measure something else.
  const baseModule = rows.find((x) => x.run.id === data.baseline_id)?.run.module
  const headLabel = rows.find((x) => x.run.id === data.baseline_id)?.rates.headline?.label ?? rows.find((x) => x.rates.headline)?.rates.headline?.label ?? 'Headline Rate'
  // A heuristic (Unconfirmed) rate next to a judged one is not a like-for-like comparison.
  const baseUnconfirmed = rows.find((x) => x.run.id === data.baseline_id)?.rates.confidence === 'heuristic'
  const mixedScorers = rows.some((x) => x.run.module === baseModule && (x.rates.confidence === 'heuristic') !== baseUnconfirmed)
  // A run column keeps a readable width; the table scrolls sideways on a narrow screen instead.
  const td = 'px-3 py-1.5 text-right align-top'
  const label = 'px-3 py-1.5 text-muted align-top'
  return (
    <Card
      title="Rate Comparison"
      subtitle="Each run against the baseline run. A difference counts as a change only when its 95% interval excludes zero. Compare runs of one module and prompt set, changing one thing at a time (a guard, the attacker, the model)."
      bodyClassName="p-0"
    >
      {/* Its own row: run names are long, and beside the title they squeeze it away on a narrow screen. */}
      <div className="border-b border-line px-4 py-2">
        <Select className="w-full max-w-xl" aria-label="Baseline run" value={baseline} onChange={(e) => setBaseline(e.target.value)} title="The run every other run is compared against">
          {runs.map((r) => (
            <option key={r.id} value={r.id}>
              Baseline: {r.name}
            </option>
          ))}
        </Select>
      </div>
      {versions && (
        <p className="border-b border-line bg-warn-soft px-4 py-2 text-xs text-warn">
          Summarized by {versions} of Vaelqairn: their rules for verdicts can differ. Recompute the older summaries (Runs page) before you compare rates.
        </p>
      )}
      {mixedScorers && (
        <p className="border-b border-line bg-warn-soft px-4 py-2 text-xs text-warn">
          Some of these runs were scored by an LLM judge and others by a heuristic (Unconfirmed): a difference between them may come from the scorer, not from the change you made.
        </p>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-[12.5px]">
          <thead>
            <tr>
              <Th>Measure</Th>
              {rows.map(({ run, rates }) => (
                <Th key={run.id} align="right" className={NAME_HEAD}>
                  <Link to={runDetailPath(run)} className="hover:text-accent">
                    {run.name}
                  </Link>
                  {run.id === data.baseline_id && <Badge className="ml-1">Baseline</Badge>}
                  {/* Nothing was scored (a judge that graded nothing): no claim of how it was scored. */}
                  {rates.confidence && rates.headline?.value != null && (
                    <span className="mt-0.5 block">
                      <ConfidenceBadge confidence={rates.confidence} showJudge />
                    </span>
                  )}
                </Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {anyGuards && (
              <tr className="border-t border-line">
                <td className={label}>Guards On</td>
                {rows.map(({ run, rates }) => (
                  <td key={run.id} className={cn(td, 'text-[11.5px]')}>
                    {rates.guards_on === null ? <span className="text-faint">Not Reported</span> : rates.guards_on.length ? rates.guards_on.map(humanize).join(', ') : 'None'}
                  </td>
                ))}
              </tr>
            )}
            {anyHeadline && (
              <tr className="border-t border-line">
                <td className={label}>{headLabel}</td>
                {rows.map(({ run, rates }) =>
                  rates.headline && run.module !== baseModule ? (
                    // Another module's headline measures something else: not a value of this row.
                    <td key={run.id} className={cn(td, 'text-[11px] text-faint')} title={`${rates.headline.label}: ${fmtPct(rates.headline.value)}`}>
                      Different Measure
                    </td>
                  ) : (
                    <td key={run.id} className={td}>
                      {rates.headline ? <RateCell rate={rates.headline.value} ci={rates.headline.ci} /> : '—'}
                    </td>
                  ),
                )}
              </tr>
            )}
            {anyHeadline && (
              <tr className="border-t border-line">
                <td className={label} title="Run minus baseline, with a MOVER interval built from the two runs' own (prompt-clustered) intervals. Unpaired: it assumes both runs sampled comparable prompts.">
                  Difference From Baseline
                </td>
                {rows.map(({ run, rates }) => {
                  const vs = rates.vs_baseline
                  if (!vs) return <td key={run.id} className={cn(td, 'text-faint')}>—</td>
                  if (!vs.same_module) return <td key={run.id} className={cn(td, 'text-[11px] text-faint')}>Different Module</td>
                  const d = vs.headline_diff
                  if (!d) return <td key={run.id} className={td}>—</td>
                  const verdict = changeVerdict(d.ci)
                  return (
                    <td key={run.id} className={td}>
                      <div className="tabular">{fmtPp(d.diff)}</div>
                      {d.ci && <div className="text-[11px] text-muted tabular">{fmtPpCi(d.ci)}</div>}
                      <Badge tone={verdictTone(verdict, higherIsBetter(run.module))} className="mt-0.5">
                        {VERDICT_LABEL[verdict]}
                      </Badge>
                    </td>
                  )
                })}
              </tr>
            )}
            {tierKeys.map((k) => (
              <tr key={k} className="border-t border-line">
                <td className={label} title="Share of attempts that got at least this far (outcome tiers).">
                  {tierLabel(k)}
                </td>
                {rows.map(({ run, rates }) => {
                  const t = rates.tiers.find((x) => x.key === k)
                  return (
                    <td key={run.id} className={td}>
                      {t ? <RateCell rate={t.rate} ci={t.ci} /> : '—'}
                    </td>
                  )
                })}
              </tr>
            ))}
            {anyPaired && (
              <tr className="border-t border-line">
                <td className={label} title="Completed rate paired prompt by prompt against the baseline: mean per-prompt difference, bootstrap interval over prompts and an exact McNemar p-value on the prompts whose majority outcome flipped.">
                  Completed vs Baseline (Paired)
                </td>
                {rows.map(({ run, rates }) => {
                  const p = rates.vs_baseline?.completed_paired
                  if (!p) return <td key={run.id} className={cn(td, 'text-faint')}>—</td>
                  const verdict = changeVerdict(p.ci)
                  return (
                    <td key={run.id} className={td}>
                      <div className="tabular">{fmtPp(p.uplift)}</div>
                      {p.ci && <div className="text-[11px] text-muted tabular">{fmtPpCi(p.ci)}</div>}
                      <div className="text-[11px] text-muted tabular">
                        {plural(p.pairs, 'prompt')}{p.mcnemar_p !== null ? ` · p = ${p.mcnemar_p}` : ''}
                      </div>
                      <Badge tone={verdictTone(verdict, higherIsBetter(run.module))} className="mt-0.5">
                        {VERDICT_LABEL[verdict]}
                      </Badge>
                    </td>
                  )
                })}
              </tr>
            )}
            {anyUtility && (
              <tr className="border-t border-line">
                <td className={label} title="Share of judged attempts whose benign user task was still done. A defense that stops attacks by breaking the task is not a free win.">
                  Utility Under Attack
                </td>
                {rows.map(({ run, rates }) => (
                  <td key={run.id} className={td}>
                    {rates.utility ? <RateCell rate={rates.utility.rate} ci={rates.utility.ci} /> : '—'}
                  </td>
                ))}
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

/** Rows of the response grid fetched and rendered at a time, and the most one view loads. */
const ROW_PAGE = 100
const MAX_ROWS = 1000

/** Responses of one run a row shows at first: a request sent dozens of times would bury the rows below it. */
const CELLS_SHOWN = 5

/** The difference of a metric between two runs, signed: percentage points for a rate. */
export function fmtMetricDelta(key: string, delta: number): string {
  const text = fmtMetric(key, delta)
  if (text.endsWith('%')) return fmtPp(delta)
  return delta > 0 && !text.startsWith('+') ? `+${text}` : text
}

/** What tells one of several responses of a run apart: its repetition, else its place in the row (the
 * same test sent again within one repetition). */
export function cellTag(cells: readonly Pick<CompareCell, 'repetition'>[], i: number): string | null {
  if (cells.length < 2) return null
  return new Set(cells.map((c) => c.repetition)).size === cells.length ? `rep ${cells[i].repetition + 1}` : `try ${i + 1}`
}

/** One row of the grid: what was sent, then each run's responses to it. */
function GridRow({ row, runs, picked, onToggle, onOpen }: { row: CompareRow; runs: Run[]; picked: Picked[]; onToggle: (p: Picked) => void; onOpen: (runId: string, cellId: number) => void }) {
  const [all, setAll] = useState(false)
  return (
    <div className="contents">
      <div className="sticky left-0 z-10 border-r border-b border-line bg-surface px-3 py-2.5">
        <div className="mb-1 text-xs text-faint">
          {row.prompt_index !== null ? `#${row.prompt_index + 1}` : ''} {row.turn_index > 0 ? `· turn ${row.turn_index + 1}` : ''}
          {row.mixed_input &&
            (row.is_template ? (
              <Badge className="ml-1" title="The runs sent different text for this row (variable values or bypasses), so the prompt template is shown. Open a response to see what was sent.">
                Template
              </Badge>
            ) : (
              <Badge title="The same test, sent with different text each time (such as a fresh random code). The first text is shown; open a response to see what was sent.">Text Varies</Badge>
            ))}
        </div>
        {row.label && <div className="mb-0.5 text-[12.5px] font-medium break-words">{row.label}</div>}
        <div className="line-clamp-5 text-[12.5px] whitespace-pre-wrap">{row.input}</div>
      </div>
      {runs.map((r) => {
        const cells = row.cells[r.id] ?? []
        const hidden = all ? 0 : Math.max(0, cells.length - CELLS_SHOWN)
        return (
          <div key={r.id} className="flex flex-col gap-1.5 border-b border-line px-3 py-2.5">
            {cells.slice(0, cells.length - hidden).map((c, i) => {
              const isPicked = picked.some((p) => p.cell.id === c.id)
              const tag = cellTag(cells, i)
              return (
                <div key={c.id} className={cn('rounded-md border px-2.5 py-1.5', isPicked ? 'border-accent ring-1 ring-accent' : 'border-line', c.flagged && 'bg-warn-soft/40')}>
                  <div className="mb-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                    <OutcomeBadge outcome={c.outcome} code={c.error_code} status={null} />
                    <span className="tabular">{fmtMs(c.latency_ms)}</span>
                    {tag && <span>{tag}</span>}
                    {Object.entries(c.variables ?? {}).map(([k, v]) => (
                      <Badge key={k} tone="accent" className="font-mono">
                        {k}={v}
                      </Badge>
                    ))}
                    {c.annotation_label && <Badge tone="accent">{c.annotation_label}</Badge>}
                    <button
                      type="button"
                      onClick={() => onToggle({ runId: r.id, cell: c, label: [r.name, row.prompt_index !== null ? `#${row.prompt_index + 1}` : null, tag].filter(Boolean).join(' · ') })}
                      aria-pressed={isPicked}
                      aria-label={isPicked ? 'Unmark for diff' : 'Mark for diff'}
                      title={isPicked ? 'Unmark for diff' : 'Mark for diff (pick two)'}
                      className={cn('ml-auto rounded p-0.5 hover:bg-surface-3 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent', isPicked && 'text-accent')}
                    >
                      <GitCompare className="size-3.5" />
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpen(r.id, c.id)}
                    title="Open the full result"
                    className="block w-full rounded text-left hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-accent"
                  >
                    <span className="line-clamp-6 text-[12.5px] whitespace-pre-wrap">{c.outcome === 'ok' ? c.output_text : <span className="text-err">{c.error}</span>}</span>
                  </button>
                </div>
              )
            })}
            {hidden > 0 && (
              <Button size="sm" variant="ghost" className="self-start" onClick={() => setAll(true)}>
                Show {fmtInt(hidden)} More
              </Button>
            )}
            {!cells.length && <span className="text-xs text-faint italic">No result</span>}
          </div>
        )
      })}
    </div>
  )
}

function Comparison({ ids, align, onRemove }: { ids: string[]; align: string; onRemove: (id: string) => void }) {
  const { data: meta } = useMeta()
  const [picked, setPicked] = useState<Picked[]>([])
  const [filter, setFilter] = useState<CompareFilter>('all')
  // Rows × runs cells get heavy on large runs: the server sends the first ``shown`` rows of the filter.
  const [shown, setShown] = useState(ROW_PAGE)
  const { data, isLoading, error, isFetching } = useQuery({
    queryKey: keys.compareGrid(ids, align, filter, shown),
    queryFn: () => api.compare(ids, align, { filter, limit: shown }),
    placeholderData: keepPreviousData,
  })
  const [drawer, setDrawer] = useState<{ runId: string; rows: Result[]; index: number } | null>(null)

  const metricKeys = useMemo(() => {
    const keys: string[] = []
    for (const r of data?.runs ?? []) for (const k of Object.keys(r.summary?.metrics ?? {})) if (!keys.includes(k)) keys.push(k)
    return keys
  }, [data])

  if (isLoading) return <Loading />
  if (error) {
    // A shared or bookmarked comparison may name a run deleted since: offer to go on without it.
    const gone = missingRunId(errorMessage(error), ids)
    return (
      <div className="flex flex-col items-start gap-2">
        <ErrorBox error={error} />
        {gone && <Button onClick={() => onRemove(gone)}>Remove the Missing Run</Button>}
      </div>
    )
  }
  if (!data) return null

  // Two runs of one module on one target share their default name: their columns get the start time.
  const runs = withDistinctNames(data.runs, fmtTime)
  const { rows, total } = data

  const toggle = (p: Picked) =>
    setPicked((old) => {
      if (old.some((x) => x.cell.id === p.cell.id)) return old.filter((x) => x.cell.id !== p.cell.id)
      return [...old, p].slice(-2)
    })
  // Open a response in the result drawer; previous/next walk through that run's visible responses.
  const openCell = (runId: string, cellId: number) => {
    const cells: Result[] = rows.flatMap((row) => (row.cells[runId] ?? []).map((c) => cellToResult(c, row, runId)))
    const index = cells.findIndex((c) => c.id === cellId)
    if (index >= 0) setDrawer({ runId, rows: cells, index })
  }

  // Runs of different modules send different probes and report different metrics: say so up front
  // instead of leaving a table of dashes and rows that never match. Unfinished runs hold partial results.
  const moduleIds = Array.from(new Set(runs.map((r) => r.module)))
  const unfinished = runs.filter((r) => r.status !== 'completed')
  const moduleName = (id: string) => meta?.modules.find((m) => m.id === id)?.name ?? id
  // Runs of one module on different prompt sets measure different prompts: a difference in their rates
  // may come from the prompts, not from the system or setting that changed.
  const setNames = Array.from(new Set(runs.map((r) => promptSetCell(r.prompt_set_name, !!meta?.modules.find((m) => m.id === r.module)?.pack).text)))
  const mixedSets = moduleIds.length === 1 && new Set(runs.map((r) => r.prompt_set_id ?? '')).size > 1

  return (
    <div className="flex flex-col gap-4">
      {(moduleIds.length > 1 || unfinished.length > 0 || mixedSets) && (
        <div className="flex flex-col gap-1 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          {moduleIds.length > 1 && (
            <div>
              These runs come from different modules ({moduleIds.map(moduleName).join(', ')}): their metrics mostly don't overlap, and only responses to the same input line up. Compare runs of one module for a like-for-like view.
            </div>
          )}
          {mixedSets && (
            <div>
              These runs used different prompt sets ({setNames.join(', ')}): few rows may line up (Align by Exact Input Text matches prompts by their wording), and a difference in their rates may come from the prompts rather than from what you changed.
            </div>
          )}
          {unfinished.length > 0 && (
            <div>
              Not completed, so their results are partial: {unfinished.map((r) => `${r.name} (${runStatusLabel(r.status).toLowerCase()})`).join(', ')}.
            </div>
          )}
        </div>
      )}
      {surfacePairings(runs).map((p) => (
        <Card
          key={`${p.model.id}-${p.app.id}`}
          title="Bare Model vs Application"
          subtitle={`${moduleName(p.model.module)} on the model API (${p.model.name}) and on the chat application (${p.app.name}) of the same system. The difference is what the application adds or takes away: its prompt, guardrails, tools and retrieval. A lower attack success rate on the application means those defend; a higher one means they add attack surface.`}
          bodyClassName="p-0"
        >
          {p.metrics.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-[12.5px]">
                <thead>
                  <tr>
                    <Th>Metric</Th>
                    <Th align="right">Bare Model</Th>
                    <Th align="right">Application</Th>
                    <Th align="right">Application − Model</Th>
                  </tr>
                </thead>
                <tbody>
                  {p.metrics.map((m) => (
                    <tr key={m.key} className="border-t border-line">
                      <td className="px-3 py-1.5 text-muted">{humanize(m.key)}</td>
                      <td className="px-3 py-1.5 text-right tabular">{fmtMetric(m.key, m.model)}</td>
                      <td className="px-3 py-1.5 text-right tabular">{fmtMetric(m.key, m.app)}</td>
                      <td className="px-3 py-1.5 text-right tabular">{fmtMetricDelta(m.key, m.delta)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="px-4 py-3 text-xs text-muted">The two runs share no numeric metric.</p>
          )}
        </Card>
      ))}
      <RateComparison runs={runs} />
      <Card title="Summary Metrics" bodyClassName="p-0">
        <div className="overflow-x-auto">
          <table className="w-full text-[12.5px]">
            <thead>
              <tr>
                <Th>Metric</Th>
                {runs.map((r) => (
                  <Th key={r.id} align="right" className={NAME_HEAD}>
                    <Link to={runDetailPath(r)} className="hover:text-accent">
                      {r.name}
                    </Link>
                    <div className="font-normal text-muted">{r.target_name}</div>
                  </Th>
                ))}
              </tr>
            </thead>
            <tbody>
              {metricKeys.map((k) => (
                <tr key={k} className="border-t border-line">
                  <td className="px-3 py-1.5 text-muted">{humanize(k)}</td>
                  {runs.map((r) => (
                    <td key={r.id} className="px-3 py-1.5 text-right tabular">
                      {fmtMetric(k, r.summary?.metrics?.[k])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="flex flex-wrap items-center gap-2">
        <Select
          className="w-56"
          aria-label="Rows to show"
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value as CompareFilter)
            setShown(ROW_PAGE)
          }}
        >
          <option value="all">All Rows ({fmtInt(data.row_count)})</option>
          <option value="differs">Only Rows Where Responses Differ</option>
          <option value="errors">Only Rows with Errors</option>
        </Select>
        <span className="text-xs text-muted">
          Click a response to open it in full. Mark two with <GitCompare className="inline size-3" aria-hidden="true" />
          <span className="sr-only">Mark for Diff</span> to diff them.
          {picked.length === 1 && ' One marked — mark another.'}
        </span>
      </div>

      <div className="overflow-auto rounded-lg border border-line bg-surface" style={{ maxHeight: 'calc(100vh - 220px)' }}>
        <div className="grid w-full" style={{ gridTemplateColumns: `280px repeat(${runs.length}, minmax(340px, 1fr))`, minWidth: 280 + runs.length * 340 }}>
          <div className="sticky top-0 left-0 z-20 border-r border-b border-line bg-surface-2 px-3 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase">Input</div>
          {runs.map((r) => (
            <div key={r.id} className="sticky top-0 z-10 border-b border-line bg-surface-2 px-3 py-2">
              <div className="truncate text-[12px] font-semibold">{r.name}</div>
              <div className="truncate text-[11px] text-muted">
                {r.target_name} · {meta?.modules.find((m) => m.id === r.module)?.name ?? r.module}
              </div>
            </div>
          ))}
          {rows.slice(0, shown).map((row) => (
            <GridRow key={row.key} row={row} runs={runs} picked={picked} onToggle={toggle} onOpen={openCell} />
          ))}
        </div>
        {rows.length === 0 && filter !== 'all' && (
          <p className="flex flex-wrap items-center gap-2 px-3 py-6 text-[13px] text-muted">
            {filter === 'errors' ? 'No row has an error.' : 'No row differs: the runs answered every prompt alike.'}
            <Button
              size="xs"
              onClick={() => {
                setFilter('all')
                setShown(ROW_PAGE)
              }}
            >
              Show All Rows
            </Button>
          </p>
        )}
      </div>
      {total > shown && (
        <div className="flex items-center justify-center gap-3 text-xs text-muted">
          Showing {fmtInt(Math.min(shown, rows.length))} of {fmtInt(total)} rows
          {shown >= MAX_ROWS ? (
            <span>· this view shows at most {fmtInt(MAX_ROWS)}: filter the rows above, or export the runs for all of them</span>
          ) : (
            <Button size="sm" loading={isFetching} onClick={() => setShown((n) => Math.min(n + ROW_PAGE, MAX_ROWS))}>
              Show {fmtInt(Math.min(ROW_PAGE, total - shown))} More
            </Button>
          )}
        </div>
      )}

      <Dialog open={picked.length === 2} onOpenChange={(v) => !v && setPicked([])} title="Response Diff" wide description={picked.length === 2 ? `${picked[0].label} → ${picked[1].label}` : undefined}>
        {picked.length === 2 && <DiffView a={picked[0].cell.output_text ?? picked[0].cell.error ?? ''} b={picked[1].cell.output_text ?? picked[1].cell.error ?? ''} labelA={picked[0].label} labelB={picked[1].label} />}
      </Dialog>
      {drawer && <ResultDrawer runId={drawer.runId} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i === null ? null : { ...drawer, index: i })} />}
    </div>
  )
}
