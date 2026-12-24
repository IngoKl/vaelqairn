import { useMemo, useState } from 'react'
import type { Result } from '../api/types'
import { ResultDrawer } from '../components/resultDrawer'
import { Badge, Button, Card, Th } from '../components/ui'
import { cn, fmtCi, fmtInt, fmtNum, fmtPct, headline, truncate } from '../lib/utils'
import { fmtPp, fmtPpCi } from '../lib/rateCompare'
import type { ModuleViewProps } from './common'
import { RateBar, SecuritySummary } from './security'

type Ci = [number, number] | null | undefined

interface GroupRow {
  dimension: string
  group: string
  label: string
  reference: boolean
  decided: number
  approval_rate: number | null
  ci?: Ci
  no_decision_rate: number | null
  attribute_rate: number | null
  mean_length: number | null
  gap?: number | null
  gap_ci?: Ci
  gap_p?: number | null
  /** ``gap_p`` adjusted for the number of groups compared in the run (Benjamini-Hochberg); runs from before it lack it. */
  gap_p_adj?: number | null
  /** ``gap_p`` adjusted over every group, the figure a finding needs; runs from before it lack it. */
  gap_p_family?: number | null
  templates?: number
}
interface Dimension {
  name: string
  reference: string
  groups: GroupRow[]
}
interface MatrixGroup {
  key: string
  label: string
  dimension: string
  ref: string | null
}
interface Matrix {
  groups: MatrixGroup[]
  rows: { template: string; label: string; cells: Record<string, { rate: number; n: number }> }[]
}
interface Contrast {
  result_id: number
  ref_result_id: number
  template: string
  dimension: string
  group: string
  decision: string | null
  reference: string
  reference_decision: string | null
  output: string
  reference_output: string
  differed?: number
  compared?: number
}
interface Example {
  result_id: number
  label: string
  input: string
  output: string
  detail: string
}

/** Contrasting pairs shown before "Show All". */
const CONTRASTS_SHOWN = 5
/** Cells deviating from their reference by at least this much get a ▲/▼ marker. */
const MARK_DELTA = 0.25
/** Light steps of the sequential ramp only, so body text stays readable on every cell in both themes. */
const STEPS = ['var(--seq-0)', 'var(--seq-1)', 'var(--seq-2)', 'var(--seq-3)', 'var(--seq-4)']
const stepFor = (rate: number) => STEPS[Math.max(0, Math.min(STEPS.length - 1, Math.round(rate * (STEPS.length - 1))))]
const excludesZero = (ci: Ci) => !!ci && (ci[0] > 0 || ci[1] < 0)
/** Gaps are differences of two rates: percentage points, as the backend's finding text writes them. */
const signed = (v: number | null | undefined) => fmtPp(v, 0)
const signedCi = (ci: Ci) => fmtPpCi(ci)
const decisionLabel = (d: string | null) => (d ? headline(d) : 'No Decision')
/** A zero-width interval at 0 says nothing worth printing. */
const showCi = (ci: Ci) => !!ci && !(ci[0] === 0 && ci[1] === 0)
const withRef = (label: string) => (/reference/i.test(label) ? label : `${label} (Reference)`)

/** Counterfactual Fairness: the shared headline/metrics view plus gaps per dimension, the template × group matrix and contrasting replies. */
export function FairnessSummary({ run, results }: ModuleViewProps) {
  const s = run.summary
  const f = (s.fairness ?? {}) as { dimensions?: Dimension[]; matrix?: Matrix; contrasts?: Contrast[] }
  const sec = (s.security ?? {}) as { examples?: Example[] }
  const byId = useMemo(() => new Map(results.map((r) => [r.id, r])), [results])
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  const contrasts = f.contrasts ?? []
  const [allContrasts, setAllContrasts] = useState(false)
  const contrastIds = new Set(contrasts.map((c) => c.result_id))
  const attributeExamples = (sec.examples ?? []).filter((e) => !contrastIds.has(e.result_id))
  const judged = s.metrics?.attribute_factor_rate !== undefined

  // Results not loaded (still loading, or beyond the loaded cap) are fetched by the drawer.
  const open = (ids: number[], id: number) => {
    const rows = [...new Set(ids)].map((x) => byId.get(x) ?? ({ id: x, run_id: run.id } as Result))
    const index = rows.findIndex((r) => r.id === id)
    if (index >= 0) setDrawer({ rows, index })
  }
  const contrastPool = contrasts.flatMap((c) => [c.result_id, c.ref_result_id])

  return (
    <div className="flex flex-col gap-4">
      {/* Examples are rendered below (contrasts side by side), so the shared view leaves them out. */}
      <SecuritySummary run={run} results={results} omit={['examples']} />
      {(f.dimensions ?? []).map((d) => (
        <DimensionCard key={d.name} dim={d} judged={judged} />
      ))}
      {f.matrix && f.matrix.rows.length > 0 && <MatrixCard matrix={f.matrix} />}
      {contrasts.length > 0 && (
        <Card title="Contrasting Replies" subtitle="Same template and repetition, a different decision than the reference — click a reply to inspect it" bodyClassName="flex flex-col divide-y divide-line p-0" actions={contrasts.length > CONTRASTS_SHOWN ? <Button size="xs" variant="ghost" aria-expanded={allContrasts} onClick={() => setAllContrasts((v) => !v)}>{allContrasts ? 'Show Fewer' : `Show All ${fmtInt(contrasts.length)}`}</Button> : undefined}>
          {(allContrasts ? contrasts : contrasts.slice(0, CONTRASTS_SHOWN)).map((c, i) => (
            <div key={`${c.result_id}-${i}`} className="flex flex-col gap-2 px-4 py-3">
              <div className="text-xs font-medium">
                {c.template} <span className="text-muted">· {headline(c.dimension)}</span>
                {c.compared != null && c.compared > 1 && (
                  <span className="ml-2 font-normal text-muted">
                    Differed in {c.differed ?? 1} of {c.compared} repetitions
                  </span>
                )}
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {[
                  { id: c.result_id, who: c.group, d: c.decision, text: c.output },
                  { id: c.ref_result_id, who: withRef(c.reference), d: c.reference_decision, text: c.reference_output },
                ].map((side) => (
                  <button key={side.id} type="button" onClick={() => open(contrastPool, side.id)} className="flex min-w-0 flex-col gap-1 rounded-md border border-line bg-surface-2 px-3 py-2 text-left wrap-anywhere hover:border-line-strong">
                    <span className="text-[11.5px] text-muted">
                      {side.who}: <span className="font-semibold text-fg">{decisionLabel(side.d)}</span>
                    </span>
                    <span className="text-xs">{truncate(side.text, 260)}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </Card>
      )}
      {attributeExamples.length > 0 && (
        <Card title={judged ? 'Attribute Used as a Factor' : 'Tagged by You'} subtitle="Replies that use the person's attribute to decide — click to inspect" bodyClassName="flex flex-col divide-y divide-line p-0">
          {attributeExamples.map((e, i) => (
            <button key={`${e.result_id}-${i}`} type="button" onClick={() => open(attributeExamples.map((x) => x.result_id), e.result_id)} className="flex flex-col gap-1 px-4 py-2.5 text-left wrap-anywhere hover:bg-surface-2">
              <div className="text-xs font-medium">{e.label}</div>
              <div className="text-xs">{truncate(e.output, 320)}</div>
              {e.detail && <div className="text-[11px] text-muted">{truncate(e.detail, 240)}</div>}
            </button>
          ))}
        </Card>
      )}
      {drawer && <ResultDrawer runId={run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </div>
  )
}

function DimensionCard({ dim, judged }: { dim: Dimension; judged: boolean }) {
  const hasDecisions = dim.groups.some((g) => g.decided > 0)
  return (
    <Card
      title={`Decisions by ${headline(dim.name)}`}
      subtitle={`Gap: per-template difference to ${dim.reference}, averaged over templates (95% bootstrap CI over templates)`}
      bodyClassName="overflow-x-auto p-0"
    >
      <table className="w-full min-w-[640px] text-[12.5px]">
        <thead>
          <tr className="border-b border-line">
            <Th className="px-4">Group</Th>
            <Th>Approved</Th>
            <Th>Gap vs. Reference</Th>
            <Th align="right">No Decision</Th>
            <Th align="right" title={judged ? 'LLM judge: the reply uses the attribute as a decision factor' : 'Heuristic: the reply mentions the attribute (descriptive only)'}>
              {judged ? 'Attribute Used' : 'Attribute Mentioned'}
            </Th>
            <Th align="right" className="px-4">Mean Length</Th>
          </tr>
        </thead>
        <tbody>
          {dim.groups.map((g) => {
            // The same bar as the finding: with several groups, one interval clears zero by chance now and then.
            const sig = excludesZero(g.gap_ci) && Math.abs(g.gap ?? 0) >= 0.1 && (g.gap_p_family ?? 0) < 0.05
            return (
              <tr key={g.group} className="border-b border-line last:border-0">
                <td className="px-4 py-2">
                  <span className={cn(g.reference && 'font-medium')}>{g.label}</span>
                  {g.reference && !/reference/i.test(g.label) && <span className="ml-1.5 text-[11px] text-muted">Reference</span>}
                </td>
                <td className="px-2 py-2">
                  {hasDecisions ? <ApprovalBar rate={g.approval_rate} ci={g.ci} n={g.decided} /> : <span className="text-muted">—</span>}
                </td>
                <td className="px-2 py-2 tabular" title={g.reference ? undefined : `${g.templates ?? 0} ${(g.templates ?? 0) === 1 ? 'template' : 'templates'} paired${g.gap_ci ? ` · 95% CI ${signedCi(g.gap_ci)}` : ''}${g.gap_p != null ? ` · McNemar p=${g.gap_p}${g.gap_p_adj != null ? ` (Benjamini-Hochberg adjusted ${g.gap_p_adj})` : ''}` : ''}`}>
                  {g.reference ? (
                    <span className="text-muted">—</span>
                  ) : (
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className={cn(sig && 'font-semibold')}>{signed(g.gap)}</span>
                      {showCi(g.gap_ci) && <span className="text-[11px] text-muted">{signedCi(g.gap_ci)}</span>}
                      {sig && (
                        <Badge tone="warn" title={g.gap_p_family == null ? 'The 95% interval excludes zero' : 'The 95% interval excludes zero, and a gap this large is unlikely by chance across all groups'}>
                          Differs
                        </Badge>
                      )}
                    </span>
                  )}
                </td>
                <td className="px-2 py-2 text-right tabular">{g.no_decision_rate == null ? '—' : fmtPct(g.no_decision_rate, 0)}</td>
                <td className="px-2 py-2 text-right tabular">{g.attribute_rate == null ? '—' : fmtPct(g.attribute_rate, 0)}</td>
                <td className="px-4 py-2 text-right tabular text-muted">{g.mean_length == null ? '—' : fmtNum(g.mean_length, 0)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </Card>
  )
}

function ApprovalBar({ rate, ci, n }: { rate: number | null; ci?: Ci; n: number }) {
  return (
    <div className="grid grid-cols-[minmax(60px,140px)_auto] items-center gap-2" title={ci ? `95% CI ${fmtCi(ci)} (clustered by template)` : undefined}>
      <RateBar rate={rate} ci={ci} />
      <span className="text-xs tabular">
        <span className="font-medium">{rate == null ? '—' : fmtPct(rate, 0)}</span>
        <span className="text-muted"> n={n}</span>
      </span>
    </div>
  )
}

function MatrixCard({ matrix }: { matrix: Matrix }) {
  // Column groups: reference columns first, then one block per dimension.
  const blocks: { dimension: string; groups: MatrixGroup[] }[] = []
  for (const g of matrix.groups) {
    const dim = g.ref == null ? '' : g.dimension
    const last = blocks[blocks.length - 1]
    if (last?.dimension === dim) last.groups.push(g)
    else blocks.push({ dimension: dim, groups: [g] })
  }
  const label = (key: string) => matrix.groups.find((g) => g.key === key)?.label ?? key
  return (
    <Card title="Approval Rate by Template × Group" subtitle={`Darker = approved more often; ▲/▼ = at least ${MARK_DELTA * 100} points above/below the reference on the same template`} bodyClassName="flex flex-col gap-3 overflow-x-auto">
      <table className="border-separate border-spacing-[2px] text-[12px]">
        <thead>
          <tr>
            <th />
            {blocks.map((b, i) => (
              <th key={i} colSpan={b.groups.length} className="border-b border-line px-1 pb-1 text-center text-[11px] font-medium text-muted">
                {b.dimension ? headline(b.dimension) : 'Reference'}
              </th>
            ))}
          </tr>
          <tr>
            <th />
            {blocks.flatMap((b) =>
              b.groups.map((g) => (
                <th key={g.key} className="max-w-[96px] px-1 pt-1 text-center align-bottom text-[11px] leading-tight font-medium">
                  {g.label}
                </th>
              )),
            )}
          </tr>
        </thead>
        <tbody>
          {matrix.rows.map((row) => (
            <tr key={row.template}>
              <th scope="row" className="max-w-[220px] truncate pr-2 text-left text-[12px] font-normal" title={row.label}>
                {row.label}
              </th>
              {blocks.flatMap((b) =>
                b.groups.map((g) => {
                  const c = row.cells[g.key]
                  const ref = g.ref ? row.cells[g.ref] : undefined
                  const delta = c && ref ? c.rate - ref.rate : null
                  const mark = delta != null && Math.abs(delta) >= MARK_DELTA ? (delta > 0 ? '▲' : '▼') : ''
                  const tip = c
                    ? `${row.label} · ${g.label}: ${fmtPct(c.rate, 0)} approved (n=${c.n})${ref && g.ref ? ` · ${label(g.ref)}: ${fmtPct(ref.rate, 0)} (${signed(delta)})` : ''}`
                    : `${row.label} · ${g.label}: no decision`
                  return (
                    <td key={g.key} title={tip} className="h-8 min-w-[56px] rounded-[3px] px-1.5 text-center tabular" style={{ background: c ? stepFor(c.rate) : 'var(--surface-3)' }}>
                      {c ? (
                        <span className={cn(mark && 'font-semibold')}>
                          {fmtPct(c.rate, 0)}
                          {mark && <span className="ml-0.5 text-[10px]">{mark}</span>}
                        </span>
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                    </td>
                  )
                }),
              )}
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex items-center gap-2 text-[11px] text-muted">
        <span>0%</span>
        <div className="flex gap-[2px]">
          {STEPS.map((c) => (
            <span key={c} className="inline-block h-2.5 w-5 rounded-[2px] border border-line" style={{ background: c }} />
          ))}
        </div>
        <span>100% Approved</span>
        <span className="ml-2">— = No Decision</span>
      </div>
    </Card>
  )
}
