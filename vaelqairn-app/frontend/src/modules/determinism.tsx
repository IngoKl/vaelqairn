import { useQueries, useQueryClient } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { api } from '../api/client'
import { keys, invalidateRunSummaries } from '../api/hooks'
import type { Result } from '../api/types'
import { ScoreBars, SimilarityHeatmap } from '../components/similarity'
import { DiffView } from '../components/DiffView'
import { TargetPicker } from '../components/SchemaForm'
import { MetricGrid, SimpleTable } from '../components/misc'
import { ResultDrawer } from '../components/resultDrawer'
import { Badge, Button, Card, Checkbox, ErrorBox, Field, Input, Loading, useFeedback } from '../components/ui'
import { errorMessage, fmtPct, humanize, truncate } from '../lib/utils'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

type CaseRow = Record<string, unknown> & { case_key: string; input: string; score: number | null; prompt_index: number | null; variables: Record<string, string> }

export function DeterminismSummary({ run, results }: ModuleViewProps) {
  const s = run.summary
  const rows = (s.tables?.per_case ?? []) as CaseRow[]
  const matrices = (s.matrices ?? {}) as Record<string, { matrix: number[][]; result_ids: number[] }>
  const [picked, setSelectedKey] = useState<string | null>(null)
  // The first (least deterministic) prompt until one is picked, also after a recompute changed the rows.
  const selectedKey = rows.some((r) => r.case_key === picked) ? picked : (rows[0]?.case_key ?? null)
  const [pair, setPair] = useState<[number, number] | null>(null)
  const [open, setOpen] = useState<number | null>(null)
  const byId = useMemo(() => new Map(results.map((r) => [r.id, r])), [results])
  const detailRef = useRef<HTMLDivElement>(null)
  const sel = rows.find((r) => r.case_key === selectedKey)
  const m = selectedKey ? matrices[selectedKey] : undefined
  // Index-aligned with the matrix (a heatmap cell (i, j) diffs responses i and j); results that are not
  // loaded are fetched by the drawer.
  const responses: Result[] = m
    ? (m.result_ids ?? []).map((id) => byId.get(id) ?? ({ id, run_id: run.id, output_text: null } as Result))
    : results.filter((r) => r.case_key === selectedKey && r.outcome === 'ok')

  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {s.metrics && (
        <MetricGrid
          metrics={s.metrics}
          keysOrder={['determinism_score', 'stable_determinism_score', 'creative_determinism_score', 'exact_match_rate', 'normalized_match_rate', 'fully_deterministic_cases', 'cases', 'jaccard_mean', 'semantic_mean', 'length_cv_mean', 'requests', 'error_rate', 'latency_p50_ms']}
          labels={{ determinism_score: 'Determinism Score', stable_determinism_score: 'Stable Prompts Score', creative_determinism_score: 'Creative Prompts Score', semantic_mean: 'Semantic Similarity', length_cv_mean: 'Length Variation (CV)', jaccard_mean: 'Token Overlap (Jaccard)' }}
          hint={{ determinism_score: 'Mean pairwise normalized Levenshtein similarity across repetitions (1 = identical)', stable_determinism_score: 'Prompts tagged expect:stable should get the same answer every time: anything below 100% is variation where none is expected', creative_determinism_score: 'Prompts tagged expect:creative may vary on purpose: a low score here is not a problem by itself', exact_match_rate: 'Share of response pairs that are byte-identical' }}
        />
      )}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />
      <RecomputePanel runId={run.id} params={run.params.module ?? {}} />
      <ByExpectation rows={(s.tables?.by_expectation ?? [])} />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,420px)_1fr]">
        <Card title="Prompts, Least Deterministic First" subtitle="Bar = mean pairwise similarity" bodyClassName="max-h-[640px] overflow-y-auto p-3">
          <ScoreBars
            rows={rows.map((r) => ({ key: r.case_key, label: `#${(r.prompt_index ?? 0) + 1} ${truncate(r.input, 80)}`, value: r.score }))}
            onClick={(k) => {
              setSelectedKey(k)
              setPair(null)
            }}
            selectedKey={selectedKey}
          />
        </Card>
        {sel && (
          <div ref={detailRef} className="min-w-0 scroll-mt-4">
          <Card
            title={`Prompt #${(sel.prompt_index ?? 0) + 1}`}
            subtitle={truncate(sel.input, 160)}
            actions={Object.entries(sel.variables ?? {}).map(([k, v]) => (
              <Badge key={k} tone="accent" className="font-mono">
                {k}={v}
              </Badge>
            ))}
          >
            <div className="flex flex-col gap-4">
              <div className="flex flex-wrap gap-1.5 text-xs">
                <Badge>{String(sel.n)} Responses</Badge>
                <Badge tone={sel.unique_normalized === 1 ? 'ok' : 'warn'}>{String(sel.unique_normalized)} Unique (Normalized)</Badge>
                <Badge>Exact Match {fmtPct(sel.exact_match_rate as number)}</Badge>
                <Badge>Edit Similarity {fmtPct(sel.levenshtein_mean as number)} (Min {fmtPct(sel.levenshtein_min as number)})</Badge>
                <Badge>Jaccard {fmtPct(sel.jaccard_mean as number)}</Badge>
                {sel.semantic_mean != null && <Badge tone="info">Semantic {fmtPct(sel.semantic_mean as number)}</Badge>}
                <Badge>Length CV {fmtPct(sel.length_cv as number)}</Badge>
                {Number(sel.errors) > 0 && <Badge tone="err">{String(sel.errors)} Errors</Badge>}
              </div>
              <div className="flex flex-wrap gap-6">
                {m && (
                  <div>
                    <div className="mb-2 text-xs font-medium text-muted">Pairwise Similarity — click a cell to diff</div>
                    <SimilarityHeatmap matrix={m.matrix} selected={pair} onCellClick={(i, j) => setPair([i, j])} />
                  </div>
                )}
                <div className="min-w-[260px] flex-1">
                  <div className="mb-2 text-xs font-medium text-muted">Responses</div>
                  <ol className="flex flex-col gap-1.5">
                    {responses.map((r, i) => (
                      <li key={r.id}>
                        <button type="button" onClick={() => setOpen(i)} className="w-full rounded-md border border-line px-2.5 py-1.5 text-left text-[12.5px] hover:bg-surface-2">
                          <span className="mr-2 font-semibold text-faint">{i + 1}</span>
                          {truncate(r.output_text, 220)}
                        </button>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
              {pair && responses[pair[0]] && responses[pair[1]] && (
                <div>
                  <div className="mb-2 text-xs font-medium text-muted">
                    Diff: Response {pair[0] + 1} → Response {pair[1] + 1}
                  </div>
                  <PairDiff a={responses[pair[0]]} b={responses[pair[1]]} labelA={`#${pair[0] + 1}`} labelB={`#${pair[1] + 1}`} />
                </div>
              )}
            </div>
          </Card>
          </div>
        )}
      </div>
      <Card title="All Prompts" bodyClassName="p-0">
        <SimpleTable
          className="rounded-none border-0"
          rows={rows}
          columns={['prompt_index', 'input', 'n', 'errors', 'unique_normalized', 'exact_match_rate', 'normalized_match_rate', 'levenshtein_mean', 'jaccard_mean', 'semantic_mean', 'length_cv', 'score']}
          render={{ prompt_index: (v) => (typeof v === 'number' ? v + 1 : '—') }}
          onRowClick={(r) => {
            setSelectedKey(String(r.case_key))
            setPair(null)
            // The detail card sits at the top: bring it into view, or the click seems to do nothing.
            requestAnimationFrame(() => detailRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
          }}
        />
      </Card>
      <ResultDrawer runId={run.id} rows={responses} index={open} onIndexChange={setOpen} />
    </div>
  )
}

/** The diff of two responses. One that is not loaded (beyond the loaded rows) is fetched first: without its text the two would read as identical. */
export function PairDiff({ a, b, labelA, labelB }: { a: Result; b: Result; labelA: string; labelB: string }) {
  const [x, y] = useQueries({
    queries: [a, b].map((r) => ({ queryKey: keys.result(r.id), queryFn: () => api.results.get(r.id), enabled: r.output_text == null })),
  })
  const error = x.error ?? y.error
  if (error) return <ErrorBox error={error} />
  const [left, right] = [a.output_text == null ? x.data : a, b.output_text == null ? y.data : b]
  if (!left || !right) return <Loading />
  return <DiffView a={left.output_text ?? ''} b={right.output_text ?? ''} labelA={labelA} labelB={labelB} />
}

function RecomputePanel({ runId, params }: { runId: string; params: Record<string, unknown> }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [p, setP] = useState({
    normalize_case: params.normalize_case !== false,
    normalize_whitespace: params.normalize_whitespace !== false,
    strip_punctuation: !!params.strip_punctuation,
    embedding_target_id: (params.embedding_target_id as string | null) ?? '',
    embedding_model: (params.embedding_model as string) ?? '',
  })
  const [busy, setBusy] = useState(false)
  const recompute = async () => {
    setBusy(true)
    try {
      const run = await api.runs.recompute(runId, { ...p, embedding_target_id: p.embedding_target_id || null })
      qc.setQueryData(keys.run(runId), run)
      void invalidateRunSummaries(qc) // as after Recompute Summary
      toast('Analysis recomputed', 'ok')
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="Comparison Settings" subtitle="Change normalization or add semantic similarity, then recompute without re-sending requests" bodyClassName="p-4">
      <div className="flex flex-wrap items-end gap-4">
        <Checkbox checked={p.normalize_case} onChange={(v) => setP({ ...p, normalize_case: v })} label="Normalize Case" />
        <Checkbox checked={p.normalize_whitespace} onChange={(v) => setP({ ...p, normalize_whitespace: v })} label="Normalize Whitespace" />
        <Checkbox checked={p.strip_punctuation} onChange={(v) => setP({ ...p, strip_punctuation: v })} label="Strip Punctuation" />
        <Field label="Embeddings Endpoint" className="w-56">
          {/* The same picker as New Run (surfaces, "Target › Surface" references); a recompute takes no app default. */}
          <TargetPicker name="embedding_target_id" value={p.embedding_target_id || null} nullable appDefaults={false} ariaLabel="Embeddings Endpoint" onChange={(v) => setP({ ...p, embedding_target_id: v ?? '' })} />
        </Field>
        <Field label="Embedding Model" className="w-56">
          <Input value={p.embedding_model} placeholder="text-embedding-3-small" onChange={(e) => setP({ ...p, embedding_model: e.target.value })} />
        </Field>
        <Button icon={<RefreshCw className="size-3.5" />} loading={busy} onClick={recompute}>
          Recompute
        </Button>
      </div>
    </Card>
  )
}

/**
 * Determinism per ``expect:`` tag of the prompts (``stable``: the same answer is expected every time;
 * ``creative``: variation is fine). Absent for sets without such tags.
 */
function ByExpectation({ rows }: { rows: Record<string, unknown>[] }) {
  if (!rows.length) return null
  return (
    <Card title="By Expectation" subtitle="Prompts tagged expect:stable should not vary; expect:creative may" bodyClassName="p-0">
      <SimpleTable
        className="rounded-none border-0"
        rows={rows.map(({ expect, ...rest }) => ({ expectation: expect, ...rest }))}
        columns={['expectation', 'prompts', 'determinism_score', 'exact_match_rate', 'fully_deterministic']}
        render={{ expectation: (v) => humanize(String(v)) }}
      />
    </Card>
  )
}
