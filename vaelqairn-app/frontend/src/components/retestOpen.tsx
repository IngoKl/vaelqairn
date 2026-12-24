import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { Finding, Retest } from '../api/types'
import { canMarkFixed, openForRetest, pendingRetestRuns, planWarnings, retestSummary, retestTitle, type RetestOutcome } from '../lib/retest'
import { cn, errorMessage, plural } from '../lib/utils'
import { Badge, Button, Dialog, ErrorBox, Loading, useFeedback } from './ui'
import { RETEST_BADGE } from './findings'

/** A finding's retest outcome in the list (a dash before the first retest). */
export function RetestBadge({ retest }: { retest?: Retest }) {
  if (!retest?.outcome) return <span className="text-muted">—</span>
  return <Badge tone={RETEST_BADGE[retest.outcome].tone}>{RETEST_BADGE[retest.outcome].label}</Badge>
}

/** Retest every open finding the Findings page shows: what would be sent is listed before anything is. */
export function RetestOpenButton({ projectId, shown }: { projectId: string; shown: Finding[] }) {
  const [open, setOpen] = useState(false)
  const eligible = openForRetest(shown)
  return (
    <>
      <Button icon={<RotateCcw className="size-3.5" />} disabled={!eligible.length} title={eligible.length ? undefined : 'No open or confirmed finding is shown'} onClick={() => setOpen(true)}>
        Retest Open Findings
      </Button>
      {open && <RetestDialog projectId={projectId} ids={eligible.map((f) => f.id)} closed={shown.length - eligible.length} onClose={() => setOpen(false)} />}
    </>
  )
}

function RetestDialog({ projectId, ids, closed, onClose }: { projectId: string; ids: string[]; closed: number; onClose: () => void }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const { data: plan, error } = useQuery({ queryKey: keys.retestPlan(projectId, ids), queryFn: () => api.findings.planRetest(projectId, ids), gcTime: 0, staleTime: Infinity })
  const start = async () => {
    setBusy(true)
    try {
      const made = await api.findings.retestMany(projectId, ids)
      toast(`Retest started: ${plural(made.runs.length, 'run')}, one after another`, 'ok')
      onClose()
    } catch (e) {
      toast(`Could not start the retest: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
      qc.invalidateQueries({ queryKey: keys.findings })
      qc.invalidateQueries({ queryKey: keys.anyRuns })
      qc.invalidateQueries({ queryKey: keys.projects })
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      title="Retest Open Findings"
      description="Each test behind these findings runs again with the same prompts and settings, against the target as it is configured now. No finding's status changes."
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} disabled={!plan?.runs.length} onClick={() => void start()}>
            Start Retest
          </Button>
        </>
      }
    >
      <ErrorBox error={error} />
      {!plan && !error && <Loading />}
      {plan && (
        <div className="flex flex-col gap-3 text-[13px]">
          <p className="font-medium">
            {plan.runs.length ? `${plural(plan.findings, 'finding')}, ${plural(plan.runs.length, 'run')}, about ${plural(plan.requests, 'request')}, one run after another.` : 'None of these findings can be retested.'}
          </p>
          {plan.runs.length > 0 && (
            <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
              {plan.runs.map((r) => (
                <li key={r.of_run_id} className="px-3 py-1.5">
                  <div className="break-words">{r.name}</div>
                  <div className="text-xs text-muted">
                    {r.target_name} · {r.module} · about {plural(r.requests, 'request')} · {plural(r.findings, 'finding')}
                  </div>
                </li>
              ))}
            </ul>
          )}
          {planWarnings(plan.runs).length > 0 && (
            <details className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-xs text-warn" open={planWarnings(plan.runs).length <= 2}>
              <summary className="cursor-pointer font-medium">{plural(planWarnings(plan.runs).length, 'launch warning')}</summary>
              <ul className="mt-1 flex flex-col gap-1.5">
                {planWarnings(plan.runs).map((w) => (
                  <li key={w.text}>
                    {w.text}
                    <div className="text-muted">{w.runs.length === plan.runs.length && plan.runs.length > 1 ? `All ${plan.runs.length} runs` : w.runs.join(', ')}</div>
                  </li>
                ))}
              </ul>
            </details>
          )}
          {plan.skipped.length > 0 && (
            <section>
              <h3 className="mb-1 text-xs font-medium text-muted uppercase">Not Retested, or Only in Part</h3>
              <ul className="flex flex-col gap-1">
                {plan.skipped.map((s) => (
                  <li key={s.finding_id}>
                    <span className="font-medium">{s.title}</span>
                    <span className="text-muted">: {s.reason}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {closed > 0 && <p className="text-xs text-muted">Left out: {plural(closed, 'shown finding')} marked Fixed, Accepted Risk or False Positive.</p>}
        </div>
      )}
    </Dialog>
  )
}

/** The retest at a glance: each outcome is a filter, and what was not reproduced can be marked as fixed. */
export function RetestBanner({
  findings,
  retests,
  filter,
  onFilter,
  selected,
  onSelect,
  shown,
}: {
  findings: Finding[]
  retests: Record<string, Retest>
  filter: string
  onFilter: (outcome: RetestOutcome | '') => void
  selected: ReadonlySet<string>
  onSelect: (ids: string[]) => void
  shown: Finding[]
}) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [busy, setBusy] = useState(false)
  const summary = retestSummary(findings, retests)
  if (!summary) return null
  const markable = shown.filter((f) => canMarkFixed(f, retests[f.id]))
  const chosen = markable.filter((f) => selected.has(f.id))
  const mark = async () => {
    if (!(await confirm({ title: 'Mark as Fixed?', body: `${plural(chosen.length, 'finding')} not reproduced by the retest will read Fixed in the list and the report. A weakness that did not show up may still be there.`, confirmLabel: 'Mark as Fixed' }))) return
    setBusy(true)
    const done = await Promise.allSettled(chosen.map((f) => api.findings.patch(f.id, { status: 'fixed' })))
    const failed = done.filter((d) => d.status === 'rejected').length
    toast(failed ? `Could not change ${plural(failed, 'finding')}` : `${plural(chosen.length, 'finding')} marked as Fixed`, failed ? 'err' : 'ok')
    setBusy(false)
    onSelect([])
    qc.invalidateQueries({ queryKey: keys.findings })
    qc.invalidateQueries({ queryKey: keys.projects })
    qc.invalidateQueries({ queryKey: keys.search })
  }
  const pending = pendingRetestRuns(retests)
  const cancel = async () => {
    if (!(await confirm({ title: 'Cancel the Retest?', body: `${plural(pending.length, 'retest run')} still queued or running will be cancelled. What they recorded is kept.`, confirmLabel: 'Cancel Retest', danger: true }))) return
    setBusy(true)
    let failed = 0
    // One at a time, from the end of the queue: cancelling the running one first would start the next.
    for (const id of pending) await api.runs.cancel(id).catch(() => failed++)
    if (failed) toast(`Could not cancel ${plural(failed, 'run')}`, 'err')
    setBusy(false)
    qc.invalidateQueries({ queryKey: keys.findings })
    qc.invalidateQueries({ queryKey: keys.anyRuns })
    qc.invalidateQueries({ queryKey: keys.projects })
  }
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface px-3 py-2 text-[13px]">
      <span className="font-medium">{retestTitle(summary.latest)}:</span>
      {summary.counts.map((c) => (
        <button key={c.outcome} type="button" aria-pressed={filter === c.outcome} title={filter === c.outcome ? 'Show every finding' : 'Show only these'} onClick={() => onFilter(filter === c.outcome ? '' : c.outcome)} className={cn('rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent', filter === c.outcome && 'ring-2 ring-accent')}>
          <Badge tone={RETEST_BADGE[c.outcome].tone}>{c.label}</Badge>
        </button>
      ))}
      {pending.length > 0 && (
        <Button size="xs" variant="ghost" loading={busy} onClick={() => void cancel()}>
          Cancel Retest
        </Button>
      )}
      {markable.length > 0 && (
        <span className="ml-auto flex flex-wrap items-center gap-1.5">
          <Button size="xs" variant="ghost" onClick={() => onSelect(chosen.length === markable.length ? [] : markable.map((f) => f.id))}>
            {chosen.length === markable.length ? 'Clear Selection' : `Select ${markable.length} Not Reproduced`}
          </Button>
          <Button size="xs" loading={busy} disabled={!chosen.length} icon={<Check className="size-3.5" />} onClick={() => void mark()}>
            Mark {chosen.length || ''} as Fixed
          </Button>
        </span>
      )}
    </div>
  )
}
