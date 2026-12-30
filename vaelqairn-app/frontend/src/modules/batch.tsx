import { useMemo, useState } from 'react'
import type { Result } from '../api/types'
import { MetricGrid, SimpleTable } from '../components/misc'
import { ResultDrawer } from '../components/resultDrawer'
import { OutcomeBadge } from '../components/status'
import { Badge, Button, Card } from '../components/ui'
import { cn, display, fmtInt, fmtMs, groupBy, truncate } from '../lib/utils'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

export function groupCases(results: Result[]) {
  const sorted = [...results].sort((a, b) => (a.prompt_index ?? 0) - (b.prompt_index ?? 0) || a.repetition - b.repetition || a.turn_index - b.turn_index)
  return Array.from(groupBy(sorted, (r) => r.case_key ?? `seq${r.seq}`).entries())
}

/**
 * The Per Prompt table's rows and columns: ``unique_responses`` shown as Distinct Replies, left out when
 * no prompt was sent more than once (one reply per prompt has nothing to compare).
 */
export function perPromptTable(rows: Record<string, unknown>[]): { rows: Record<string, unknown>[]; columns: string[] } {
  const repeated = rows.some((r) => Number(r.responses) > 1)
  return {
    rows: rows.map(({ unique_responses, ...rest }) => ({ ...rest, distinct_replies: unique_responses })),
    columns: ['prompt_index', 'input', 'variables', ...(rows.some((r) => Number(r.turns) > 1) ? ['turns'] : []), 'responses', 'ok', ...(repeated ? ['distinct_replies'] : []), 'latency_mean_ms'],
  }
}

/** Badge tone of a prompt's distinct replies: one reply every time is good, several warn; no OK reply says nothing. */
export function distinctTone(distinct: unknown, ok: unknown): 'ok' | 'warn' | 'neutral' {
  const n = Number(distinct)
  if (!(Number(ok) > 0) || !(n > 0)) return 'neutral'
  return n === 1 ? (Number(ok) > 1 ? 'ok' : 'neutral') : 'warn'
}

export function BatchSummary({ run }: ModuleViewProps) {
  const s = run.summary
  // "Identical Across Repetitions" is null with one repetition per prompt (nothing to compare): no tile then.
  const metrics = s.metrics && Object.fromEntries(Object.entries(s.metrics).filter(([k, v]) => !(k === 'identical_across_repetitions' && v == null)))
  const perPrompt = s.tables?.per_case ? perPromptTable(s.tables.per_case) : null
  const variables = (v: unknown) =>
    Object.entries((v as Record<string, string>) ?? {})
      .map(([k, x]) => `${k}=${x}`)
      .join(', ') || '—'
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {metrics && <MetricGrid metrics={metrics} keysOrder={['conversations', 'completed_conversations', 'requests', 'ok', 'error_rate', 'cases', 'identical_across_repetitions', 'latency_mean_ms', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms', 'tokens_out_total']} />}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />
      {perPrompt && (
        <Card title="Per Prompt" subtitle={perPrompt.columns.includes('distinct_replies') ? "Distinct Replies: distinct replies among a prompt's complete repetitions (1 = the same every time). A scripted conversation counts as one, with all its turns." : undefined} bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={perPrompt.rows}
            columns={perPrompt.columns}
            render={{
              prompt_index: (v) => (typeof v === 'number' ? v + 1 : '—'),
              variables,
              distinct_replies: (v, row) => <Badge tone={distinctTone(v, row.ok)}>{display(v)}</Badge>,
            }}
          />
        </Card>
      )}
      {/* Scripted conversations (prompts with several turns), and runs of the former Conversation module. */}
      {s.tables?.per_turn && (
        <Card title="Per Turn" bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={s.tables.per_turn.map(({ turn_index, ...rest }) => ({ turn: Number(turn_index) + 1, ...rest }))}
            columns={['turn', 'sent', 'ok', 'latency_mean_ms']}
          />
        </Card>
      )}
      {s.tables?.per_conversation && (
        <Card title="Per Conversation" bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={s.tables.per_conversation}
            columns={['prompt_index', 'repetition', 'variables', 'turns_ok', 'turns_total', 'total_latency_ms', 'conversation_id']}
            render={{
              prompt_index: (v) => (typeof v === 'number' ? v + 1 : '—'),
              repetition: (v) => Number(v) + 1,
              variables,
            }}
          />
        </Card>
      )}
    </div>
  )
}

/** Prompt × repetition grid of outputs. */
export function PivotView({ run, results }: ModuleViewProps) {
  const cases = useMemo(() => groupCases(results), [results])
  const reps = results.reduce((n, r) => Math.max(n, r.repetition + 1), 1)
  const ordered = useMemo(() => cases.flatMap(([, rs]) => rs), [cases])
  const [open, setOpen] = useState<number | null>(null)
  // The rows as they were when the drawer opened: results of a live run arrive in between, and the
  // drawer must not move on to another one (H / N would mark it).
  const [drawerRows, setDrawerRows] = useState<Result[]>([])
  const show = (r: Result) => {
    setDrawerRows(ordered)
    setOpen(ordered.indexOf(r))
  }
  const [limit, setLimit] = useState(PIVOT_PAGE)
  if (!cases.length) return <p className="text-[13px] text-muted">No results yet. Responses appear here as the run sends its prompts.</p>
  return (
    <>
      <div className="overflow-auto rounded-lg border border-line bg-surface" style={{ maxHeight: 'calc(100vh - 280px)' }}>
        <div role="table" aria-label="Responses by prompt and repetition" aria-rowcount={cases.length + 1} className="grid w-full" style={{ gridTemplateColumns: `280px repeat(${reps}, minmax(320px, 1fr))`, minWidth: 280 + reps * 320 }}>
          <div role="row" className="contents">
            <div role="columnheader" className="sticky top-0 left-0 z-20 border-r border-b border-line bg-surface-2 px-3 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase">
              Prompt
            </div>
            {Array.from({ length: reps }, (_, i) => (
              <div key={i} role="columnheader" className="sticky top-0 z-10 border-b border-line bg-surface-2 px-3 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase">
                Repetition {i + 1}
              </div>
            ))}
          </div>
          {cases.slice(0, limit).map(([key, rs]) => {
            const first = rs[0]
            const unique = new Set(rs.filter((r) => r.outcome === 'ok').map((r) => r.output_text)).size
            const reference = rs.find((r) => r.outcome === 'ok')?.output_text
            return (
              <div key={key} role="row" className="contents">
                <div role="rowheader" className="sticky left-0 z-10 border-r border-b border-line bg-surface px-3 py-2.5">
                  <div className="mb-1 flex flex-wrap items-center gap-1">
                    <span className="text-xs font-semibold text-faint">#{(first.prompt_index ?? 0) + 1}</span>
                    {Object.entries(first.variables ?? {}).map(([k, v]) => (
                      <Badge key={k} tone="accent" className="font-mono">
                        {k}={v}
                      </Badge>
                    ))}
                    {rs.length > 1 && <Badge tone={unique <= 1 ? 'ok' : 'warn'}>{unique} Unique</Badge>}
                  </div>
                  <div className="line-clamp-5 text-[12.5px] whitespace-pre-wrap">{first.input_text}</div>
                </div>
                {Array.from({ length: reps }, (_, rep) => {
                  const r = rs.find((x) => x.repetition === rep)
                  if (!r) return <div key={rep} role="cell" className="border-b border-line" />
                  const differs = r.outcome === 'ok' && reference !== undefined && r.output_text !== reference
                  return (
                    // The cell holds the button (a button with role="cell" would no longer be a button to screen readers).
                    <div key={rep} role="cell" className={cn('border-b border-l-2 border-line', r.outcome === 'ok' ? (differs ? 'border-l-warn/60' : 'border-l-transparent') : 'border-l-err/60', r.flagged && 'bg-warn-soft/40')}>
                      <button type="button" onClick={() => show(r)} className="block size-full px-3 py-2.5 text-left hover:bg-surface-2">
                        <div className="mb-1 flex items-center gap-1.5 text-[11px] text-muted">
                          <OutcomeBadge outcome={r.outcome} code={r.error_code} status={r.http_status} />
                          <span className="tabular">{fmtMs(r.latency_ms)}</span>
                          {differs && <span className="text-warn">differs from first</span>}
                          {r.annotation_label && <Badge tone="accent">{r.annotation_label}</Badge>}
                        </div>
                        <div className="line-clamp-6 text-[12.5px] whitespace-pre-wrap">{r.outcome === 'ok' ? r.output_text : <span className="text-err">{truncate(r.error, 300)}</span>}</div>
                      </button>
                    </div>
                  )
                })}
              </div>
            )
          })}
        </div>
      </div>
      {cases.length > limit && (
        <div className="mt-2 flex items-center gap-2 text-xs text-muted">
          Showing {fmtInt(limit)} of {fmtInt(cases.length)} prompts.
          <Button size="xs" onClick={() => setLimit((n) => n + PIVOT_PAGE)}>
            Show More
          </Button>
        </div>
      )}
      <ResultDrawer runId={run.id} rows={drawerRows} index={open} onIndexChange={setOpen} />
    </>
  )
}

/** Prompts rendered at once in the pivot (each row holds one cell per repetition). */
const PIVOT_PAGE = 100
