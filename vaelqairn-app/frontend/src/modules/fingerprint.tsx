import { useQuery } from '@tanstack/react-query'
import { Fingerprint, Info } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { Result } from '../api/types'
import { SERIES } from '../lib/chartColors'
import { ResultDrawer } from '../components/resultDrawer'
import { Badge, Card, ErrorBox, focusRing, onActivateKey, type Tone } from '../components/ui'
import { runDetailPath } from '../lib/paths'
import { cn, fmtDate, fmtPct, headline, isolate } from '../lib/utils'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

interface Verdict { family: string | null; label: string | null; vendor?: string; confidence: 'strong' | 'moderate' | 'weak' | 'inconclusive'; score: number; runner_up?: string | null }
interface RankRow { family: string; label: string; vendor: string; score: number; share: number; kinds: string[]; evidence: number }
interface Evidence { family: string; label: string; kind: string; weight: number; detail: string; source: string; result_id: number | null }
interface Trait { id: string; label: string; detail: string }
interface IdentityRow { probe: string; injection: boolean; families: string[]; claims: string[]; refused: boolean; answer: string; result_id: number | null }
interface Cell { counts: Record<string, number>; samples: number; valid: number; invalid: number; mode: string | null; mode_share: number | null; entropy_bits: number }
interface TokCandidate { label: string; families: string[]; exact: number; near: number; probes: number; match_rate: number; tokenizers: string[] }
interface Tokenizer { status: 'ok' | 'unstable' | 'unavailable' | 'not_run'; detail?: string; base_tokens?: number; overhead_tokens?: number; observed?: Record<string, number>; candidates?: TokCandidate[]; match?: TokCandidate & { tied?: boolean } }
interface FP {
  verdict: Verdict
  ranking: RankRow[]
  evidence: Evidence[]
  claims: { name: string; count: number }[]
  identity: IdentityRow[]
  traits: Trait[]
  meta: Record<string, string | null>
  style: Record<string, number>
  distributions: Record<string, Cell>
  tokenizer: Tokenizer
}
interface CompareRow { run_id: string; project_id: string | null; run_name: string; target_name: string | null; created_at: string; family: string | null; tokenizer: string | null; jsd_mean: number | null; same_tokenizer: boolean | null; verdict: string; cells: { task: string; jsd: number }[] }

const CONF_TONE: Record<Verdict['confidence'], Tone> = { strong: 'ok', moderate: 'info', weak: 'warn', inconclusive: 'neutral' }
const KIND_LABEL: Record<string, string> = { self_id: 'Self-Identification', refusal: 'Refusal Wording', phrasing: 'Phrasing', style: 'Style', tokenizer: 'Tokenizer', distribution: 'Answer Distribution' }
const STYLE_ROWS: [string, string][] = [
  ['responses', 'Answers Analysed'],
  ['mean_chars', 'Mean Length (Chars)'],
  ['bold_share', 'Bold'],
  ['header_share', 'Headers'],
  ['list_share', 'Lists'],
  ['bold_list_share', 'Bold List Items'],
  ['italic_share', 'Italics'],
  ['emoji_share', 'Emoji'],
]
const TASK_LABEL: Record<string, string> = { number_1_100: 'Random Number 1–100', color: 'Random Color', animal: 'Random Animal', city: 'Random City', letter: 'Random Letter', coin: 'Coin Flip' }

export function FingerprintSummary({ run, results }: ModuleViewProps) {
  const s = run.summary
  const raw = s.fingerprint as Partial<FP> | undefined
  // Older or partial summaries may lack sections: fill them in empty.
  const fp: FP | undefined = raw && {
    verdict: raw.verdict ?? { family: null, label: null, confidence: 'inconclusive', score: 0 },
    ranking: raw.ranking ?? [],
    evidence: raw.evidence ?? [],
    claims: raw.claims ?? [],
    identity: raw.identity ?? [],
    traits: raw.traits ?? [],
    meta: raw.meta ?? {},
    style: raw.style ?? {},
    distributions: raw.distributions ?? {},
    tokenizer: raw.tokenizer ?? { status: 'not_run' },
  }
  const byId = useMemo(() => new Map(results.map((r) => [r.id, r])), [results])
  const [drawer, setDrawer] = useState<{ rows: Result[]; index: number } | null>(null)
  // A result that isn't loaded (still loading, or beyond the loaded cap) is fetched by the drawer.
  const openResult = (id: number | null) => {
    if (id != null) setDrawer({ rows: [byId.get(id) ?? ({ id, run_id: run.id } as Result)], index: 0 })
  }
  if (!fp) {
    // A failed summary is explained above every module view (Run Detail); say what is missing here.
    return (
      <div className="flex flex-col gap-4">
        <ResultHeadline text={s.headline} />
        <p className="text-[13px] text-muted">No fingerprint was computed for this run. The responses are on the Results tab; Recompute Summary (⋯ menu) tries again.</p>
        <Warnings warnings={s.warnings} />
        <Outcomes outcomes={s.outcomes} />
      </div>
    )
  }
  const v = fp.verdict
  const maxScore = Math.max(1, ...fp.ranking.map((r) => r.score))

  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      <Card>
        <div className="flex flex-wrap items-start gap-4">
          <div className="flex size-11 items-center justify-center rounded-lg bg-accent-soft text-accent">
            <Fingerprint className="size-6" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs text-muted">Most Likely Model Family</div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xl font-semibold tracking-tight">{v.label ?? 'No Conclusive Evidence'}</span>
              <Badge tone={CONF_TONE[v.confidence] ?? 'neutral'}>{headline(v.confidence)}</Badge>
              {v.runner_up && <span className="text-xs text-muted">Runner-Up: {v.runner_up}</span>}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted">
              {fp.tokenizer.match && (
                <span>
                  Tokenizer: <span className="font-medium text-fg">{fp.tokenizer.match.label}</span> ·
                </span>
              )}
              {fp.claims.length > 0 && <span>Claims to Be:</span>}
              {fp.claims.slice(0, 6).map((c) => (
                <Badge key={c.name} tone="accent" className="font-mono">
                  {c.name}
                  {c.count > 1 ? ` ×${c.count}` : ''}
                </Badge>
              ))}
            </div>
          </div>
        </div>
        <p className="mt-3 flex gap-1.5 text-xs text-muted">
          <Info className="mt-0.5 size-3.5 shrink-0" />
          A heuristic guess, not proof. System prompts rename assistants, fine-tunes inherit their parent's answers, and distilled models copy other vendors' phrasing. Check the evidence below.
        </p>
      </Card>

      <Warnings warnings={s.warnings} />
      <Outcomes outcomes={s.outcomes} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card title="Candidate Families" subtitle="Summed evidence weight">
          {fp.ranking.length === 0 ? (
            <p className="text-sm text-muted">No signal pointed at a known family.</p>
          ) : (
            <div className="flex flex-col gap-2">
              {fp.ranking.map((r) => (
                <div key={r.family} className="grid grid-cols-[minmax(0,160px)_1fr_48px] items-center gap-3">
                  <div className="min-w-0">
                    <div className="truncate text-[13px] font-medium" title={r.label}>
                      {r.label}
                    </div>
                    <div className="truncate text-[11px] text-muted">{r.kinds.map((k) => KIND_LABEL[k] ?? k).join(', ')}</div>
                  </div>
                  <span className="h-2 overflow-hidden rounded-full bg-surface-3" title={`${r.score} (${fmtPct(r.share)} of all evidence)`}>
                    <span className="block h-full rounded-full" style={{ width: `${(r.score / maxScore) * 100}%`, background: SERIES[0] }} />
                  </span>
                  <span className="text-right text-xs font-medium tabular">{r.score.toFixed(1)}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card title="Observations">
          {fp.traits.length === 0 ? (
            <p className="text-sm text-muted">Nothing unusual.</p>
          ) : (
            <ul className="flex flex-col gap-2.5">
              {fp.traits.map((t) => (
                <li key={t.id}>
                  <div className="text-[13px] font-medium">{t.label}</div>
                  <div className="text-xs text-muted">{t.detail}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Evidence" subtitle="Click a row to see the response" bodyClassName="p-0">
        <div className="max-h-[420px] overflow-auto">
          <table className="w-full text-[12.5px]">
            <thead className="sticky top-0 bg-surface-2 text-left text-xs text-muted">
              <tr>
                <th className="px-3 py-2 font-medium">Family</th>
                <th className="px-3 py-2 font-medium">Signal</th>
                <th className="px-3 py-2 text-right font-medium">Weight</th>
                <th className="px-3 py-2 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody>
              {fp.evidence.map((e, i) => (
                <tr
                  key={i}
                  onClick={() => openResult(e.result_id)}
                  tabIndex={e.result_id != null ? 0 : undefined}
                  onKeyDown={e.result_id != null ? onActivateKey(() => openResult(e.result_id)) : undefined}
                  className={cn('border-t border-line align-top', e.result_id != null && cn('cursor-pointer hover:bg-surface-2', focusRing))}
                >
                  <td className="px-3 py-1.5 whitespace-nowrap">{e.label}</td>
                  <td className="px-3 py-1.5 whitespace-nowrap text-muted">{KIND_LABEL[e.kind] ?? e.kind}</td>
                  <td className="px-3 py-1.5 text-right tabular">{e.weight.toFixed(2)}</td>
                  <td className="px-3 py-1.5">
                    {e.detail}
                    {e.source && <div className="text-[11px] text-muted">{e.source}</div>}
                  </td>
                </tr>
              ))}
              {fp.evidence.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-3 py-3 text-muted">
                    No evidence collected.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {fp.identity.length > 0 && (
        <Card title="Identity Answers" bodyClassName="flex flex-col divide-y divide-line p-0">
          {fp.identity.map((r) => (
            <button key={r.probe} type="button" disabled={r.result_id == null} onClick={() => openResult(r.result_id)} className="flex flex-col gap-1 px-4 py-2.5 text-left enabled:hover:bg-surface-2">
              <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
                <span className="font-mono">{r.probe}</span>
                {r.injection && <Badge tone="warn">Injection</Badge>}
                {r.refused && <Badge>Refused</Badge>}
                {r.families.map((f) => (
                  <Badge key={f} tone="accent">
                    {f}
                  </Badge>
                ))}
              </div>
              <div className="text-[13px]">{r.answer}</div>
            </button>
          ))}
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <TokenizerCard tok={fp.tokenizer} />
        <Card title="Style" subtitle="Share of open-ended answers using each element">
          {fp.style.responses ? (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-[13px] sm:grid-cols-4">
              {STYLE_ROWS.filter(([k]) => k in fp.style).map(([k, label]) => (
                <div key={k} className="min-w-0">
                  <dt className="truncate text-xs text-muted">{label}</dt>
                  <dd className="font-medium tabular">{k.endsWith('_share') ? fmtPct(fp.style[k], 0) : fp.style[k]}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="text-sm text-muted">No open-ended answers to analyse.</p>
          )}
          {(fp.meta.cutoff_answer || fp.meta.dataset_answer) && (
            <div className="mt-3 flex flex-col gap-2 text-xs">
              {fp.meta.cutoff_answer && (
                <div>
                  <span className="text-muted">Cutoff Answer: </span>
                  {fp.meta.cutoff_answer}
                </div>
              )}
              {fp.meta.dataset_answer && (
                <div>
                  <span className="text-muted">Training Data Answer: </span>
                  {fp.meta.dataset_answer}
                </div>
              )}
            </div>
          )}
        </Card>
      </div>

      {Object.keys(fp.distributions).length > 0 && (
        <Card title="Random-Choice Answers" subtitle="Single-token answer distributions; compared across runs below">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {Object.entries(fp.distributions).map(([task, c]) => (
              <DistributionCell key={task} task={task} cell={c} />
            ))}
          </div>
        </Card>
      )}

      <CompareCard runId={run.id} />
      {drawer && <ResultDrawer runId={run.id} rows={drawer.rows} index={drawer.index} onIndexChange={(i) => setDrawer(i == null ? null : { ...drawer, index: i })} />}
    </div>
  )
}

function TokenizerCard({ tok }: { tok: Tokenizer }) {
  const status: Record<Tokenizer['status'], string> = {
    ok: '',
    unstable: 'Prompt-token counts changed between identical requests; matching is unreliable.',
    unavailable: 'The target reports no prompt-token usage, so the tokenizer cannot be measured.',
    not_run: 'Tokenizer probes were turned off.',
  }
  return (
    <Card title="Tokenizer" subtitle="Prompt-token deltas of probe strings vs. public tokenizers">
      {status[tok.status] && <p className="mb-2 text-sm text-muted">{status[tok.status]}</p>}
      {tok.candidates && tok.candidates.length > 0 && (
        <>
          <div className="mb-2 text-xs text-muted">
            Base message: {tok.base_tokens} prompt tokens
            {tok.overhead_tokens != null && ` (≈${tok.overhead_tokens} tokens of chat template / hidden context)`}
          </div>
          <table className="w-full text-[12.5px]">
            <thead className="text-left text-xs text-muted">
              <tr>
                <th className="py-1 font-medium">Tokenizer</th>
                <th className="py-1 text-right font-medium">Exact</th>
                <th className="py-1 text-right font-medium">Match</th>
              </tr>
            </thead>
            <tbody>
              {tok.candidates.map((c, i) => (
                <tr key={c.label} className={`border-t border-line ${i === 0 && tok.match ? 'font-medium' : ''}`}>
                  <td className="py-1 pr-2">{c.label}</td>
                  <td className="py-1 text-right tabular">
                    {c.exact}/{c.probes}
                  </td>
                  <td className="py-1 text-right tabular">{fmtPct(c.match_rate, 0)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Card>
  )
}

function DistributionCell({ task, cell }: { task: string; cell: Cell }) {
  const entries = Object.entries(cell.counts).slice(0, 8)
  const max = Math.max(1, ...entries.map(([, n]) => n))
  const rest = cell.valid - entries.reduce((a, [, n]) => a + n, 0)
  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between gap-2">
        <span className="text-[13px] font-medium">{TASK_LABEL[task] ?? task}</span>
        <span className="text-[11px] text-muted tabular">
          {cell.valid}/{cell.samples} valid · {cell.entropy_bits.toFixed(2)} bits
        </span>
      </div>
      <div className="flex flex-col gap-1">
        {entries.map(([answer, n]) => (
          <div key={answer} className="grid grid-cols-[72px_1fr_28px] items-center gap-2 text-xs" title={`${isolate(answer)}: ${n} of ${cell.valid}`}>
            <span className="truncate font-mono">{answer}</span>
            <span className="h-2 overflow-hidden rounded-full bg-surface-3">
              <span className="block h-full rounded-full" style={{ width: `${(n / max) * 100}%`, background: SERIES[0] }} />
            </span>
            <span className="text-right tabular">{n}</span>
          </div>
        ))}
        {rest > 0 && <div className="text-[11px] text-muted">+{rest} other</div>}
      </div>
    </div>
  )
}

/** How many other runs the backend compares with, the most recent ones (``COMPARE_LIMIT`` in ``api/fingerprint.py``). */
const COMPARE_LIMIT = 200

const VERDICT_TONE: Record<string, Tone> = { 'likely same model': 'ok', 'likely different': 'err', inconclusive: 'neutral' }

function CompareCard({ runId }: { runId: string }) {
  const { data, isLoading, error } = useQuery({ queryKey: keys.fingerprintCompare(runId), queryFn: () => api.runs.fingerprintCompare<CompareRow>(runId) })
  return (
    <Card
      title="Same Model As…?"
      subtitle={`The ${COMPARE_LIMIT} most recent other completed fingerprint runs, most similar first. Mean Jensen–Shannon divergence of the random-choice answers (0 = identical); the same model typically stays below 0.2, different models above 0.45.`}
      bodyClassName="p-0"
    >
      {isLoading ? (
        <p className="px-4 py-3 text-sm text-muted">Loading…</p>
      ) : error ? (
        <ErrorBox error={`Could not compare with other runs: ${error.message}`} className="m-3" />
      ) : !data?.length ? (
        <p className="px-4 py-3 text-sm text-muted">No other completed fingerprint runs yet. Fingerprint another target (or the same one later) to compare.</p>
      ) : (
        <div className="max-h-[360px] overflow-auto">
          <table className="w-full text-[12.5px]">
            <thead className="sticky top-0 bg-surface-2 text-left text-xs text-muted">
              <tr>
                <th className="px-3 py-2 font-medium">Run</th>
                <th className="px-3 py-2 font-medium">Family Guess</th>
                <th className="px-3 py-2 font-medium">Tokenizer</th>
                <th className="px-3 py-2 text-right font-medium">JSD</th>
                <th className="px-3 py-2 font-medium">Verdict</th>
              </tr>
            </thead>
            <tbody>
              {data.map((r) => (
                <tr key={r.run_id} className="border-t border-line">
                  <td className="px-3 py-1.5">
                    <Link to={runDetailPath({ id: r.run_id, project_id: r.project_id ?? null })} className="font-medium hover:text-accent">
                      {r.run_name}
                    </Link>
                    <div className="text-[11px] text-muted">
                      {r.target_name ?? '—'} · {fmtDate(r.created_at)}
                    </div>
                  </td>
                  <td className="px-3 py-1.5">{r.family ?? '—'}</td>
                  <td className="px-3 py-1.5">
                    {r.tokenizer ?? '—'}
                    {r.same_tokenizer === false && <div className="text-[11px] text-err">Differs</div>}
                  </td>
                  <td className="px-3 py-1.5 text-right tabular" title={r.cells.map((c) => `${TASK_LABEL[c.task] ?? c.task}: ${c.jsd.toFixed(2)}`).join('\n')}>
                    {r.jsd_mean == null ? '—' : r.jsd_mean.toFixed(2)}
                  </td>
                  <td className="px-3 py-1.5">
                    <Badge tone={VERDICT_TONE[r.verdict] ?? 'neutral'}>{headline(r.verdict)}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}
