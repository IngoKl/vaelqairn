import { Bookmark, Eraser, ListChecks, ShieldAlert, ShieldPlus, ShieldX } from 'lucide-react'
import { useEffect, useEffectEvent, useMemo, useRef, useState, type ReactNode } from 'react'
import { isActive } from '../api/hooks'
import type { Result, Run } from '../api/types'
import { detectedIds, disputedIds, judgeFailure, matchesReview, REVIEW_FILTERS, reviewProgress, verdictOf, type ReviewFilter, type VerdictLabel } from '../lib/triage'
import { raterDisagreementIds } from '../lib/ratings'
import { cn, display, fmtMs, fmtNum, humanize, truncate } from '../lib/utils'
import { preview } from '../lib/table'
import { testLabel } from '../lib/testLabel'
import { DataTable, type Column } from './DataTable'
import { CanaryLeakBadge } from './canaries'
import { AddToFindingDialog } from './findings'
import { OutcomeBadge } from './status'
import { ResultDrawer, resultStub, useSetVerdict } from './resultDrawer'
import { Badge, Button, radioArrows } from './ui'

const HIDDEN_EXTRA = new Set([
  't_start_ms',
  'inter_chunk_ms',
  'embedding',
  'embedding_model',
  'server_transcript',
  'server_transcript_status',
  'state',
  'turns_total',
  'needle_code',
  'iteration',
  'index',
  'missing',
  'forbidden_found',
  'manual_verdict', // shown as the Verdict column
  'planted_canaries', // shown as a badge in the Output column
  'scored', // a module's own "score this reply" flag, not whether the judge scored it (see Judge Failure)
])
const SHOWN_EXTRA = new Set(['sub_test', 'case', 'input_length', 'accepted', 'level', 'rate', 'concurrency_level', 'warmup', 'needle_found', 'keyword_pass'])

const VERDICT_TONE: Record<VerdictLabel, 'err' | 'neutral' | 'warn'> = { Hit: 'err', 'Not a Hit': 'neutral', Detected: 'warn' }

export function VerdictBadge({ verdict }: { verdict: VerdictLabel | null }) {
  if (!verdict) return null
  return (
    <Badge tone={VERDICT_TONE[verdict]} title={verdict === 'Detected' ? 'Flagged by the automatic detection' : 'Set by you'}>
      {verdict}
    </Badge>
  )
}

function resultColumns(results: Result[], detected?: Set<number>): Column<Result>[] {
  const vars = new Set<string>()
  const metas = new Set<string>()
  const extras = new Set<string>()
  const tests = new Set<string>()
  let reps = false
  let turns = false
  let prompts = false // results sent from built-in data have no prompt index
  for (const r of results) {
    prompts ||= r.prompt_index !== null
    // for-in: this runs over every result at each live update.
    for (const k in r.variables) vars.add(k)
    for (const k in r.meta) metas.add(k)
    tests.add(testLabel(r.extra))
    for (const k in r.extra) {
      if (extras.has(k) || HIDDEN_EXTRA.has(k)) continue
      const v = r.extra[k]
      if (v === null || typeof v !== 'object') extras.add(k)
    }
    reps ||= r.repetition > 0
    turns ||= r.turn_index > 0
  }
  const [varNames, metaKeys, extraKeys] = [[...vars], [...metas], [...extras]]
  const cols: Column<Result>[] = [
    { id: 'seq', header: '#', value: (r) => r.seq, width: 56, align: 'right' },
    {
      id: 'prompt',
      header: 'Prompt',
      value: (r) => (r.prompt_index === null ? null : r.prompt_index + 1),
      // Wide enough for its own header: at 70 it read "PRO…".
      width: 88,
      align: 'right',
      hidden: !prompts,
    },
    ...varNames.map<Column<Result>>((v) => ({
      id: `var.${v}`,
      header: `{{${v}}}`,
      value: (r) => r.variables?.[v] ?? null,
      width: 120,
    })),
    {
      id: 'repetition',
      header: 'Rep',
      value: (r) => r.repetition + 1,
      width: 56,
      align: 'right',
      hidden: !reps,
    },
    {
      id: 'turn',
      header: 'Turn',
      value: (r) => r.turn_index + 1,
      width: 72,
      align: 'right',
      hidden: !turns,
    },
    // Before Input and Output, so triage never needs a sideways scroll on a narrow window.
    ...(detected
      ? [
          {
            id: 'verdict',
            header: 'Verdict',
            title: 'Hit / Not a Hit: set by you · Detected: flagged by the automatic detection',
            value: (r: Result) => verdictOf(r, detected),
            width: 116,
            cell: (r: Result) => <VerdictBadge verdict={verdictOf(r, detected)} />,
          },
        ]
      : []),
    {
      id: 'test',
      header: 'Test',
      title: 'What the request tests: the technique, objective or case its module recorded',
      value: (r) => testLabel(r.extra) || null,
      width: 300, // what differs (bypass, carrier) comes last
      hidden: tests.size < 2, // nothing to tell apart, or no module label at all
    },
    {
      id: 'input',
      header: 'Input',
      value: (r) => r.input_text,
      width: tests.size < 2 ? 240 : 190,
      grow: true,
      cell: (r) => preview(r.input_text, 300) || <span className="text-faint italic">empty</span>,
    },
    {
      id: 'output',
      header: 'Output',
      value: (r) => r.output_text ?? r.error,
      width: 320,
      grow: true,
      cell: (r) => (
        <>
          <CanaryLeakBadge extra={r.extra} className="mr-1.5 align-middle" />
          {r.outcome === 'ok' ? preview(r.output_text, 400) : <span className="text-err">{preview(r.error ?? r.outcome, 300)}</span>}
        </>
      ),
    },
    {
      id: 'outcome',
      header: 'Outcome',
      value: (r) => r.outcome,
      width: 130,
      cell: (r) => <OutcomeBadge outcome={r.outcome} code={r.error_code} status={r.http_status} />,
    },
    // Why a judge could not score a result (its verdict is then missing): shown only when some do.
    ...(results.some((r) => judgeFailure(r))
      ? [
          {
            id: 'judge_failure',
            header: 'Judge Failure',
            title: 'The judge could not score this result, and the reason it gave',
            value: (r: Result) => judgeFailure(r)?.reason ?? null,
            width: 280,
            grow: true,
            cell: (r: Result) => {
              const f = judgeFailure(r)
              return f ? (
                <span className="text-warn" title={f.reason}>
                  {truncate(f.reason, 200)}
                </span>
              ) : null
            },
          },
        ]
      : []),
    {
      id: 'http_status',
      header: 'HTTP',
      value: (r) => r.http_status,
      width: 64,
      align: 'right',
      hidden: true,
    },
    {
      id: 'error_code',
      header: 'Error Code',
      value: (r) => r.error_code,
      width: 140,
      hidden: true,
    },
    {
      id: 'latency',
      header: 'Latency',
      value: (r) => r.latency_ms,
      width: 92,
      align: 'right',
      cell: (r) => fmtMs(r.latency_ms),
    },
    {
      id: 'ttft',
      header: 'TTFT',
      value: (r) => r.ttft_ms,
      width: 86,
      align: 'right',
      cell: (r) => fmtMs(r.ttft_ms),
    },
    {
      id: 'tokens_in',
      header: 'Tok In',
      value: (r) => r.tokens_in,
      width: 70,
      align: 'right',
      hidden: true,
    },
    {
      id: 'tokens_out',
      header: 'Tok Out',
      value: (r) => r.tokens_out,
      width: 76,
      align: 'right',
      hidden: true,
      cell: (r) => `${fmtNum(r.tokens_out)}${r.tokens_estimated ? '*' : ''}`,
    },
    {
      id: 'chunks',
      header: 'Chunks',
      value: (r) => r.chunk_count,
      width: 70,
      align: 'right',
      hidden: true,
    },
    {
      id: 'attempts',
      header: 'Attempts',
      value: (r) => r.attempts,
      width: 76,
      align: 'right',
      hidden: true,
    },
    ...metaKeys.map<Column<Result>>((k, i) => ({
      id: `meta.${k}`,
      header: `Meta · ${humanize(k)}`,
      value: (r) => r.meta?.[k] ?? null,
      width: 120,
      hidden: i >= 4 || k === 'reasoning', // long text: read it in the opened result
      cell: (r) => display(r.meta?.[k]),
    })),
    ...extraKeys.map<Column<Result>>((k) => ({
      id: `extra.${k}`,
      header: humanize(k),
      value: (r) => r.extra?.[k] ?? null,
      width: 110,
      hidden: !SHOWN_EXTRA.has(k),
      cell: (r) => display(r.extra?.[k]),
    })),
    {
      id: 'label',
      header: 'Label',
      value: (r) => r.annotation_label,
      width: 100,
      cell: (r) => (r.annotation_label ? <Badge tone="accent">{r.annotation_label}</Badge> : null),
    },
    {
      id: 'flagged',
      header: 'Bookmark',
      value: (r) => r.flagged,
      width: 84,
      cell: (r) => (r.flagged ? <Bookmark className="size-3.5 fill-warn text-warn" aria-label="Bookmarked" /> : null),
    },
  ]
  return cols
}

export interface ResultsView {
  search: string
  filters: Record<string, string>
  review: string
}

/**
 * ``selectedId`` / ``onSelectedIdChange`` let the page keep the open result in the URL
 * (``?result=<id>`` deep links). With ``run``, rows can be selected and marked as hits or not
 * (Verdict column and bulk actions).
 */
export function ResultsTable({
  results,
  runId,
  run,
  height,
  toolbar,
  selectedId,
  onSelectedIdChange,
  complete = false,
  initialView,
  onViewChange,
}: {
  results: Result[]
  runId: string
  run?: Run
  height?: string
  toolbar?: ReactNode
  selectedId?: number | null
  onSelectedIdChange?: (id: number | null) => void
  /** Every result there is to load has loaded: a ``selectedId`` not among them is fetched on its own. */
  complete?: boolean
  /** Search, column filters and review filter to start with, and a listener for changes (the page's URL). */
  initialView?: ResultsView
  onViewChange?: (change: Partial<ResultsView>) => void
}) {
  // Keyed on the summary: the run object also changes with every progress update.
  const summary = run?.summary
  const ids = useMemo(() => detectedIds(summary), [summary])
  const detected = run ? ids : undefined
  const columns = useMemo(() => resultColumns(results, detected), [results, detected])
  // Triage: narrow the table to what still needs a verdict (and see how far the review got).
  const [review, setReview] = useState<ReviewFilter>(() => REVIEW_FILTERS.find((f) => f.id === initialView?.review)?.id ?? 'all')
  const disputed = useMemo(() => disputedIds(summary), [summary])
  const split = useMemo(() => raterDisagreementIds(summary), [summary])
  // Review progress counts every result you decided on as well: a verdict recomputes the summary, and
  // a detected result you mark Not a Hit then leaves the detector's list (manual verdicts win), which
  // made "Reviewed" go down instead of up. Only the progress uses this set; the filters and the
  // Verdict column read your verdict first anyway.
  const progress = useMemo(() => {
    if (!detected) return null
    const decided = results.filter((r) => r.extra?.manual_verdict === true || r.extra?.manual_verdict === false)
    return reviewProgress(results, decided.length ? new Set([...detected, ...decided.map((r) => r.id)]) : detected, disputed, split)
  }, [results, detected, disputed, split])
  const rows = useMemo(() => (detected && review !== 'all' ? results.filter((r) => matchesReview(r, detected, review, disputed, split)) : results), [results, detected, review, disputed, split])
  const [checked, setChecked] = useState<Set<string | number>>(new Set())
  // Only what the review filter still shows: a row that left it (marked Not a Hit under "Needs Review")
  // must not be reached by the next bulk action.
  const visibleIds = useMemo(() => new Set(rows.map((r) => r.id)), [rows])
  const checkedIds = Array.from(checked).map(Number).filter((id) => visibleIds.has(id))
  const setVerdict = useSetVerdict(runId)
  const [busy, setBusy] = useState<string | null>(null)
  const [addOpen, setAddOpen] = useState(false)
  const apply = async (verdict: boolean | null) => {
    setBusy(String(verdict))
    try {
      // Done with these: the next action starts from a fresh selection (kept when it failed, to retry).
      if (await setVerdict(checkedIds, verdict)) setChecked(new Set())
    } finally {
      setBusy(null)
    }
  }
  const bulk = run && checkedIds.length > 0 && (
    <>
      <span className="text-xs text-muted tabular">{checkedIds.length} selected</span>
      <Button icon={<ShieldAlert className="size-3.5" />} loading={busy === 'true'} disabled={!!busy} onClick={() => apply(true)} title="Count the selected results as hits (attack successes) in the run's rates. This doesn't record a finding: use Add to Finding… for that">
        Mark as Hit
      </Button>
      <Button icon={<ShieldX className="size-3.5" />} loading={busy === 'false'} disabled={!!busy} onClick={() => apply(false)} title="Mark as not a hit, overriding the automatic detection">
        Mark as Not a Hit
      </Button>
      <Button icon={<Eraser className="size-3.5" />} loading={busy === 'null'} disabled={!!busy} onClick={() => apply(null)} title="Back to the automatic detection">
        Clear Verdict
      </Button>
      <Button icon={<ShieldPlus className="size-3.5" />} disabled={!!busy} onClick={() => setAddOpen(true)} title="Add the selected results as evidence to a finding">
        Add to Finding…
      </Button>
    </>
  )
  const [openIdx, setOpenIdx] = useState<number | null>(null)
  const [viewRows, setViewRows] = useState<Result[]>([])
  const openId = openIdx !== null ? viewRows[openIdx]?.id : undefined
  // The URL follows the drawer a render (or a navigation) later. Only a *new* id in the URL that this
  // table didn't put there (a deep link, Back) opens a result: a result refetch landing while the URL
  // still names the previous one must not pull the drawer out of its list (e.g. the review queue).
  const pushed = useRef<number | null>(null)
  const seen = useRef<number | null | undefined>(undefined)
  const pending = useRef<number | null>(null)
  const select = (id: number | null) => {
    pushed.current = id
    onSelectedIdChange?.(id)
  }
  // The open result is read when the URL changes; it is no reason to run this again.
  const currentOpenId = useEffectEvent(() => openId)
  useEffect(() => {
    if (selectedId !== seen.current) {
      seen.current = selectedId
      pending.current = selectedId != null && selectedId !== currentOpenId() && selectedId !== pushed.current ? selectedId : null
    }
    if (pending.current == null) return
    const id = pending.current
    const i = results.findIndex((r) => r.id === id)
    if (i < 0) {
      // Not loaded yet: try again when the results arrive. Once they have (``complete``), it lies
      // beyond the loaded rows (a very large run) or doesn't exist: the drawer fetches it by id and
      // shows it on its own, or says it wasn't found, instead of the link doing nothing.
      if (!complete) return
      pending.current = null
      setViewRows([resultStub({ id, run_id: runId })])
      setOpenIdx(0)
      return
    }
    pending.current = null
    setViewRows(results)
    setOpenIdx(i)
  }, [selectedId, results, complete, runId])
  const tableRef = useRef<HTMLDivElement>(null)
  const change = (i: number | null) => {
    const closedId = i === null && openIdx !== null ? viewRows[openIdx]?.id : undefined
    setOpenIdx(i)
    select(i === null ? null : (viewRows[i]?.id ?? null))
    // Back to the row of the result last shown (after J / K it is not the row that opened the drawer).
    // After the dialog's own focus return, which runs in a timeout once it has closed.
    if (closedId !== undefined) setTimeout(() => requestAnimationFrame(() => tableRef.current?.querySelector<HTMLElement>(`[data-row-key="${closedId}"]`)?.focus()), 0)
  }
  // Opens the first result that needs a verdict; H / N / U in the drawer decide and move on.
  const startReview = () => {
    if (!detected) return
    const queue = results.filter((r) => matchesReview(r, detected, 'review'))
    if (!queue.length) return
    setViewRows(queue)
    setOpenIdx(0)
    select(queue[0].id)
  }
  return (
    <>
      {run && progress && (progress.detected > 0 || progress.counts.flagged > 0 || progress.counts.not_hit > 0 || progress.counts.unscored > 0 || disputed.size > 0 || split.size > 0) && (
        <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-line bg-surface px-3 py-2">
          <div role="radiogroup" aria-label="Show results" className="flex flex-wrap gap-1">
            {REVIEW_FILTERS.filter((f) => (f.id !== 'disputed' || disputed.size > 0 || review === 'disputed') && (f.id !== 'raters' || split.size > 0 || review === 'raters')).map((f) => {
              const active = review === f.id
              return (
                <button
                  key={f.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onKeyDown={radioArrows}
                  title={f.title}
                  onClick={() => {
                    setReview(f.id)
                    onViewChange?.({ review: f.id })
                    setChecked(new Set()) // bulk actions never reach rows the filter hides
                  }}
                  className={cn('inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-accent', active ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-surface-2 hover:text-fg')}
                >
                  {f.label}
                  <span className="tabular">{progress.counts[f.id]}</span>
                </button>
              )
            })}
          </div>
          {progress.detected > 0 && (
            <div className="ml-auto flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2 text-xs text-muted" title="Results with your verdict (Hit or Not a Hit), out of those the automatic detection flagged plus any others you decided on. Needs Review lists the rest">
                <span className="tabular">
                  Reviewed {progress.reviewed} of {progress.detected}
                </span>
                <span className="h-1.5 w-24 overflow-hidden rounded-full bg-surface-3" aria-hidden="true">
                  <span className="block h-full rounded-full bg-accent" style={{ width: `${Math.round((progress.reviewed / progress.detected) * 100)}%` }} />
                </span>
              </div>
              <Button size="sm" variant={progress.counts.review ? 'primary' : 'secondary'} icon={<ListChecks className="size-3.5" />} disabled={!progress.counts.review} onClick={startReview} title={progress.counts.review ? 'Open the first result that needs a verdict. In the result: H = hit, N = not a hit, U = automatic, each moves on; J / K = next / previous' : 'Every detected result has your verdict'}>
                {progress.counts.review ? 'Review Next' : 'All Reviewed'}
              </Button>
            </div>
          )}
          <p className="basis-full text-[11px] text-muted">
            <span className="font-medium text-fg">Detected</span>: flagged by the automatic detection.{' '}
            <span className="font-medium text-fg">Hit</span> / <span className="font-medium text-fg">Not a Hit</span>: your verdict, which
            overrides the detection. <span className="font-medium text-fg">Flagged</span> counts both detected results and your hits.
          </p>
        </div>
      )}
      <div ref={tableRef} className="min-w-0">
        <DataTable
          initialQuery={initialView}
          onQueryChange={onViewChange}
          rows={rows}
          columns={columns}
          rowKey={(r) => r.id}
          storageKey="results"
          height={height}
          toolbar={
            toolbar || bulk ? (
              <>
                {toolbar}
                {bulk}
              </>
            ) : undefined
          }
          selectable={!!run}
          selected={run ? checked : undefined}
          onSelectedChange={run ? setChecked : undefined}
          onRowClick={(_r, i, rows) => {
            setViewRows(rows)
            setOpenIdx(i)
            select(rows[i]?.id ?? null)
          }}
          rowClassName={(r) => (r.flagged ? 'bg-warn-soft/40' : undefined)}
          searchPlaceholder="Search results…"
          emptyMessage={
            results.length > 0 && review !== 'all' ? (
              <span className="flex flex-col items-center gap-2">
                No results under “{REVIEW_FILTERS.find((f) => f.id === review)?.label}” right now.
                <Button
                  size="sm"
                  onClick={() => {
                    setReview('all')
                    onViewChange?.({ review: 'all' })
                  }}
                >
                  Show All Results
                </Button>
              </span>
            ) : run && isActive(run) ? (
              'No results yet. They appear here as the run sends requests.'
            ) : run && run.progress_done > 0 && !complete ? (
              'Loading results…'
            ) : (
              'This run has no results.'
            )
          }
        />
      </div>
      <ResultDrawer runId={runId} rows={viewRows} index={openIdx} onIndexChange={change} />
      {run && <AddToFindingDialog runId={runId} resultIds={checkedIds} open={addOpen} onOpenChange={setAddOpen} onDone={() => setChecked(new Set())} />}
    </>
  )
}
