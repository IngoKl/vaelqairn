import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { keys, useProjectUsage } from '../api/hooks'
import type { Project, UsageCounts } from '../api/types'
import { fmtCompact, fmtInt } from '../lib/utils'
import { Badge, Card, ErrorBox, Spinner } from './ui'

function estimatedNote(c: UsageCounts): string | undefined {
  if (!c.estimated) return undefined
  return `${fmtInt(c.estimated)} of ${fmtInt(c.exchanges)} exchanges had no usage reported by the system; their tokens are estimated (about 4 characters per token).`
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
    <Card title="Usage" subtitle="Requests and tokens, retries and helper models included">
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
          <div className="flex flex-col divide-y divide-line border-t border-line">
            {usage.targets.map((r) => (
              <div key={r.target_id ?? r.name} className="flex items-center gap-2 py-1.5 text-xs">
                <span className="min-w-0 flex-1 truncate" title={r.name}>
                  {r.name}
                </span>
                {r.role === 'helper' && (
                  <Badge title="Not tested itself: an LLM judge, attacker model or embeddings endpoint used by a run">Helper</Badge>
                )}
                <span className="text-muted tabular" title={`${fmtInt(r.total.requests)} requests · ${fmtInt(r.total.tokens_in)} tokens sent · ${fmtInt(r.total.tokens_out)} tokens received`}>
                  {fmtInt(r.total.requests)} req · {fmtCompact(r.total.tokens_in)} / {fmtCompact(r.total.tokens_out)}
                </span>
              </div>
            ))}
          </div>
          {estimatedNote(t) && <p className="text-[11px] text-muted">~ {estimatedNote(t)}</p>}
        </div>
      )}
    </Card>
  )
}
