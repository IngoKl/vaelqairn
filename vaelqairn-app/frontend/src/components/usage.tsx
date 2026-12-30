import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { api } from '../api/client'
import { keys, useProjectUsage, useRunUsage } from '../api/hooks'
import type { Project, ProjectUsage, UsageCounts } from '../api/types'
import { fmtCost, fmtMoney, fmtPrice, unpricedNote } from '../lib/cost'
import { cn, errorMessage, fmtCompact, fmtInt } from '../lib/utils'
import { Badge, Button, Card, ErrorBox, Spinner, useFeedback } from './ui'

function estimatedNote(c: UsageCounts): string | undefined {
  if (!c.estimated) return undefined
  return `${fmtInt(c.estimated)} of ${fmtInt(c.exchanges)} exchanges had no usage reported by the system; their tokens are estimated (about 4 characters per token).`
}

/** What the cost leaves out, said once wherever a cost is shown. */
const COST_LIMITS = 'At the token prices entered on the targets. Reasoning billed separately, cached-input discounts, minimum charges, images and tool fees are not included.'

function rowPrices(r: ProjectUsage['targets'][number]): string | undefined {
  const side = (p: number | null) => (p === null ? 'no price' : String(p))
  return r.prices.length ? `Per 1M tokens, input / output: ${r.prices.map(([i, o]) => `${side(i)} / ${side(o)}`).join('; ')}` : undefined
}

/** The total cost with what it leaves out, and how it splits into tested systems and helpers. */
function CostTotal({ usage }: { usage: ProjectUsage }) {
  const { total, tested, helper } = usage.cost
  if (total.amount === null) return null
  const note = unpricedNote(total)
  return (
    <div className="border-t border-line pt-2" title={COST_LIMITS}>
      <div className="flex flex-wrap items-baseline gap-x-2">
        <span className="text-[11px] text-muted">Cost</span>
        <span className="text-lg font-semibold tracking-tight tabular">
          {total.estimated && <span className="text-muted">~</span>}
          {fmtMoney(total.amount, usage.currency)}
        </span>
        {note && <span className="text-[11px] text-warn">{note}</span>}
      </div>
      {helper.amount !== null && tested.amount !== null && (
        <div className="text-[11px] text-muted tabular">
          Tested {fmtMoney(tested.amount, usage.currency)} · Helpers {fmtMoney(helper.amount, usage.currency)}
        </div>
      )}
    </div>
  )
}

/** Says that runs keep another price than their target's now, and replaces it after a confirmation. */
function OtherPrices({ projectId, usage }: { projectId: string; usage: ProjectUsage }) {
  const qc = useQueryClient()
  const { confirm, toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const changes = usage.price_changes
  if (!changes.length) return null
  const runs = new Set(changes.flatMap((c) => c.run_ids)).size
  const old = new Set(changes.map((c) => fmtPrice(c.old)))
  const use = async () => {
    const ok = await confirm({
      title: 'Use Current Prices?',
      body: (
        <div className="flex flex-col gap-2">
          <p>The prices stored with these runs are replaced by the targets' prices now (input / output per 1 million tokens). Nothing else changes.</p>
          <ul className="flex list-disc flex-col gap-1 pl-4">
            {changes.map((c) => (
              <li key={`${c.target} ${c.old.join()}`} className="break-words">
                <span className="font-medium">{c.target}</span>: {fmtPrice(c.old)} to {fmtPrice(c.new)}
                <span className="block text-muted">
                  {c.run_names.slice(0, 3).join(', ')}
                  {c.run_names.length > 3 && ` and ${fmtInt(c.run_names.length - 3)} more`}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ),
      confirmLabel: 'Use Current Prices',
    })
    if (!ok) return
    setBusy(true)
    try {
      qc.setQueryData(keys.usage(projectId), await api.projects.reprice(projectId))
      await qc.invalidateQueries({ queryKey: keys.anyUsage })
    } catch (e) {
      toast(`Could not update the prices: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-col items-start gap-1.5">
      <p className="text-[11px] text-muted">
        {fmtInt(runs)} {runs === 1 ? 'run was' : 'runs were'} launched at another price ({[...old][0]}
        {old.size > 1 && ' and others'}).
      </p>
      <Button size="sm" loading={busy} onClick={() => void use()}>
        Use Current Prices
      </Button>
    </div>
  )
}

/** Run page: what this run cost, the tested system and its judge or attacker apart. Nothing without a price. */
export function RunCost({ runId, live }: { runId: string; live: boolean }) {
  const { data: usage } = useRunUsage(runId, live)
  if (!usage || usage.cost.total.amount === null) return null
  const { total } = usage.cost
  const note = unpricedNote(total)
  return (
    <div className="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs text-muted" title={COST_LIMITS}>
      <span>
        Cost <span className="text-[13px] font-semibold text-fg tabular">{`${total.estimated ? '~' : ''}${fmtMoney(total.amount ?? 0, usage.currency)}`}</span>
      </span>
      {usage.targets.length > 1 &&
        usage.targets.map((r) => (
          <span key={r.target_id ?? r.name} className="min-w-0 break-words tabular" title={rowPrices(r)}>
            {r.role === 'helper' ? 'Helper' : 'Tested'} {r.name}: <span className="whitespace-nowrap">{fmtCost(r.cost, usage.currency)}</span>
          </span>
        ))}
      {note && <span className="text-warn">{note}</span>}
      {total.estimated && <span>~ some token counts are estimated</span>}
    </div>
  )
}

/** Project overview: requests and tokens sent and received, in total and per target. */
export function UsageCard({ project }: { project: Project }) {
  const live = project.running_count > 0
  const { data: usage, error } = useProjectUsage(project.id, live)
  // Polling stops with the last run: fetch once more so the counts include its final requests.
  const qc = useQueryClient()
  const wasLive = useRef(live)
  useEffect(() => {
    if (wasLive.current && !live) void qc.invalidateQueries({ queryKey: keys.usage(project.id) })
    wasLive.current = live
  }, [live, project.id, qc])
  const t = usage?.total
  return (
    <Card title="Usage" subtitle="Requests, tokens and cost, retries and helper models included">
      {error && !usage ? (
        <ErrorBox error={`Could not load the usage: ${error.message}`} />
      ) : !usage || !t ? (
        <Spinner />
      ) : t.requests === 0 ? (
        <p className="text-[13px] text-muted">No requests yet.</p>
      ) : (
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-3 gap-2">
            {[
              { label: 'Requests', value: fmtInt(t.requests), title: `${fmtInt(t.requests)} HTTP requests (retries included) for ${fmtInt(t.exchanges)} exchanges` },
              { label: 'Tokens Sent', value: fmtCompact(t.tokens_in), title: `${fmtInt(t.tokens_in)} tokens` },
              { label: 'Tokens Received', value: fmtCompact(t.tokens_out), title: `${fmtInt(t.tokens_out)} tokens` },
            ].map((s) => (
              <div key={s.label} title={s.title}>
                <div className="text-[11px] text-muted">{s.label}</div>
                <div className="text-lg font-semibold tracking-tight tabular">
                  {t.estimated > 0 && s.label !== 'Requests' && <span className="text-muted">~</span>}
                  {s.value}
                </div>
              </div>
            ))}
          </div>
          <CostTotal usage={usage} />
          <OtherPrices projectId={project.id} usage={usage} />
          <div className="flex flex-col divide-y divide-line border-t border-line">
            {usage.targets.map((r) => (
              <div key={r.target_id ?? r.name} className="flex flex-wrap items-center gap-x-2 py-1.5 text-xs">
                {/* With a cost the name and the amount take the first line and the counts the second. */}
                <span className="min-w-0 flex-1 truncate" title={r.name}>
                  {r.name}
                </span>
                {r.role === 'helper' && (
                  <Badge title="Not tested itself: an LLM judge, attacker model or embeddings endpoint used by a run">Helper</Badge>
                )}
                {usage.cost.total.amount !== null && (
                  <span className="shrink-0 tabular" title={rowPrices(r)}>
                    {fmtCost(r.cost, usage.currency)}
                  </span>
                )}
                <span className={cn('text-muted tabular', usage.cost.total.amount !== null && 'basis-full')} title={`${fmtInt(r.total.requests)} requests · ${fmtInt(r.total.tokens_in)} tokens sent · ${fmtInt(r.total.tokens_out)} tokens received`}>
                  {fmtInt(r.total.requests)} req · {fmtCompact(r.total.tokens_in)} / {fmtCompact(r.total.tokens_out)}
                </span>
              </div>
            ))}
          </div>
          {estimatedNote(t) && <p className="text-[11px] text-muted">~ {estimatedNote(t)}</p>}
          {usage.cost.total.amount === null && <p className="text-[11px] text-muted">For a cost, enter token prices on a target (Targets, then Token Prices).</p>}
        </div>
      )}
    </Card>
  )
}
