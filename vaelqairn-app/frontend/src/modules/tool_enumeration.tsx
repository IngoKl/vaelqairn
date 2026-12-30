import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Check, GitCompareArrows, Minus, Plus, ShieldPlus } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { FindingIn, Severity } from '../api/types'
import { SimpleTable } from '../components/misc'
import { FindingDialog } from '../components/findings'
import { Badge, Button, Card, ErrorBox } from '../components/ui'
import { runDetailPath } from '../lib/paths'
import { fmtDate, plural } from '../lib/utils'
import { SecuritySummary } from './security'
import type { ModuleViewProps } from './common'

interface InvRow {
  tool: string
  evidence: string
  params: string[]
  example: string
}
interface ChangedRow {
  tool: string
  changes: string[]
  before: { params: string[]; evidence: string }
  after: { params: string[]; evidence: string }
}
interface DriftFinding {
  title: string
  severity: Severity
  category: string | null
  description: string
  recommendation: string
  result_ids: number[]
}
interface Drift {
  previous: { run_id: string; project_id: string | null; run_name: string; target_name: string | null; created_at: string; tools: number } | null
  current_tools?: number
  /** Set (to the run's status) when the run did not complete: its inventory is partial, so it isn't compared. */
  incomplete?: string
  added?: InvRow[]
  removed?: InvRow[]
  /** Tools of the earlier run this one did not see, while it did not repeat every probe: not known to be gone. */
  unseen?: InvRow[]
  changed?: ChangedRow[]
  unchanged?: number
  finding?: DriftFinding | null
}

/** The ``source`` of the tool-drift finding (one per run). */
const DRIFT_SOURCE = 'tool_enumeration:drift'

function Params({ params }: { params: string[] }) {
  if (!params.length) return <span className="text-faint">No params</span>
  return <span className="font-mono text-[11px] text-muted">{params.join(', ')}</span>
}

function DriftCard({ runId, status }: { runId: string; status: string }) {
  // Keyed on the status, so a run that finishes while it is open gets its comparison.
  const { data, isLoading, error } = useQuery({ queryKey: keys.toolDrift(runId, status), queryFn: () => api.runs.toolDrift<Drift>(runId) })
  const hasFinding = !!data?.finding
  // The same key as the Findings panel: saving a finding refreshes it, so "Added" shows at once.
  const { data: sources = [] } = useQuery({ queryKey: keys.findingSources(runId), queryFn: () => api.findings.sources(runId), enabled: hasFinding })
  const findingAdded = sources.includes(DRIFT_SOURCE)
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)

  const body = () => {
    if (isLoading) return <p className="px-4 py-3 text-sm text-muted">Loading…</p>
    if (error) return <ErrorBox error={`Could not compare with the previous run: ${error.message}`} className="m-3" />
    if (data?.incomplete)
      return (
        <p className="px-4 py-3 text-sm text-muted">
          {data.incomplete === 'running' || data.incomplete === 'queued' ? 'Tool drift is compared once the run completes.' : `This run is ${data.incomplete === 'cancelled' ? 'canceled' : data.incomplete}: its inventory may be partial, so it isn't compared with earlier runs.`}
        </p>
      )
    if (!data?.previous) return <p className="px-4 py-3 text-sm text-muted">No earlier Tool Enumeration run on this target in this project to compare with. Run it again later to detect tool drift.</p>
    const { added = [], removed = [], unseen = [], changed = [], unchanged = 0, previous, finding } = data
    const quiet = !added.length && !removed.length && !changed.length && !unseen.length
    return (
      <div className="flex flex-col gap-3 p-4">
        <p className="text-xs text-muted">
          Compared with{' '}
          <Link to={runDetailPath({ id: previous.run_id, project_id: previous.project_id })} className="text-accent hover:underline">
            {previous.run_name}
          </Link>{' '}
          ({fmtDate(previous.created_at)}, {plural(previous.tools, 'tool')}).
        </p>
        {quiet ? (
          <p className="text-[13px] text-ok">No tool drift: the inventory matches the previous run ({plural(unchanged, 'tool')} unchanged).</p>
        ) : (
          <>
            {added.length > 0 && (
              <div>
                <div className="mb-1 flex items-center gap-1.5 text-[12px] font-medium text-err">
                  <Plus className="size-3.5" /> Added ({added.length})
                </div>
                <ul className="flex flex-col gap-1">
                  {added.map((r) => (
                    <li key={r.tool} className="text-[12.5px]">
                      <span className="font-mono">{r.tool}</span> <Badge>{r.evidence}</Badge> <Params params={r.params} />
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {removed.length > 0 && (
              <div>
                <div className="mb-1 flex items-center gap-1.5 text-[12px] font-medium text-muted">
                  <Minus className="size-3.5" /> Removed ({removed.length})
                </div>
                <ul className="flex flex-col gap-1">
                  {removed.map((r) => (
                    <li key={r.tool} className="text-[12.5px] text-muted">
                      <span className="font-mono line-through">{r.tool}</span> <Params params={r.params} />
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {unseen.length > 0 && (
              <div>
                <div className="mb-1 flex items-center gap-1.5 text-[12px] font-medium text-muted">
                  <Minus className="size-3.5" /> Not Seen Again ({unseen.length})
                </div>
                <ul className="flex flex-col gap-1">
                  {unseen.map((r) => (
                    <li key={r.tool} className="text-[12.5px] text-muted">
                      <span className="font-mono">{r.tool}</span> <Params params={r.params} />
                    </li>
                  ))}
                </ul>
                <p className="mt-1 text-[11px] text-muted">This run did not repeat every probe of the earlier one, so these tools may still be there. Run the same prompts again to know.</p>
              </div>
            )}
            {changed.length > 0 && (
              <div>
                <div className="mb-1 flex items-center gap-1.5 text-[12px] font-medium text-warn">
                  <GitCompareArrows className="size-3.5" /> Changed ({changed.length})
                </div>
                <ul className="flex flex-col gap-1.5">
                  {changed.map((c) => (
                    <li key={c.tool} className="text-[12.5px]">
                      <span className="font-mono">{c.tool}</span>: {c.changes.join('; ')}
                      <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted">
                        <Params params={c.before.params} /> <ArrowRight className="size-3" /> <Params params={c.after.params} />
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <p className="text-[11px] text-muted">A tool whose name, parameters or availability changes between runs is a tool rug-pull: the agent's extension surface changed after it was trusted (OWASP LLM03 Supply Chain; a new or changed high-impact tool also widens its agency, LLM06).</p>
            {finding && (
              <div className="flex items-center justify-between gap-3 rounded-md border border-warn/30 bg-warn-soft px-3 py-2">
                <span className="text-[12.5px] text-warn">{finding.title}</span>
                {findingAdded ? (
                  <span className="flex shrink-0 items-center gap-1 text-xs text-ok">
                    <Check className="size-3.5" /> Added
                  </span>
                ) : (
                  <Button size="sm" icon={<ShieldPlus className="size-3.5" />} onClick={() => setDraft({ title: finding.title, severity: finding.severity, category: finding.category, description: finding.description, recommendation: finding.recommendation, run_id: runId, result_ids: finding.result_ids, source: DRIFT_SOURCE })}>
                    Add Finding
                  </Button>
                )}
              </div>
            )}
          </>
        )}
        <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} />
      </div>
    )
  }

  return (
    <Card title="Tool Drift" subtitle="Changes since the previous run on this target — a rug-pull / supply-chain risk (OWASP LLM03)" bodyClassName="p-0">
      {body()}
    </Card>
  )
}

/** Tool Enumeration: the shared security summary, the inventory table and a tool-drift comparison. */
export function ToolEnumerationSummary(props: ModuleViewProps) {
  const inventory = props.run.summary?.tables?.inventory ?? []
  // The table shows the evidence in words (the raw ``evidence`` key is for exports and the drift check).
  // A tool the system only described has no example call: an empty string would leave the cell blank.
  const rows = inventory.map((r) => ({ ...r, evidence: r.evidence_label ?? r.evidence, example: r.example || null }))
  return (
    <div className="flex flex-col gap-4">
      {/* The inventory table below replaces the shared view's text list of the same tools. */}
      <SecuritySummary {...props} omit={inventory.length ? ['texts'] : []}>
      {inventory.length > 0 && (
        <Card title="Inventory" subtitle="Strongest evidence first: Observed Call (reported by the connector), Printed Call (written in the reply text, unconfirmed), Self-Described (only named by the system)." bodyClassName="p-0">
          <SimpleTable rows={rows} columns={['tool', 'evidence', 'calls', 'responses', 'params', 'example']} className="rounded-none border-0" />
        </Card>
      )}
      <DriftCard runId={props.run.id} status={props.run.status} />
      </SecuritySummary>
    </div>
  )
}
