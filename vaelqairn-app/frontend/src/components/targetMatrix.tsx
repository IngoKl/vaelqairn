import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Copy, Download, Square } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateRuns, keys, useAllRuns } from '../api/hooks'
import type { TargetMatrix, TargetMatrixCell, TargetMatrixRow } from '../api/types'
import { projectPath, runDetailPath } from '../lib/paths'
import { fmtPp } from '../lib/rateCompare'
import { mixedScoring } from '../lib/runHealth'
import { comparisonGroups, headlineText, marksExplained, matrixCsv, matrixMarkdown, measureLabel, stateLabel } from '../lib/targetMatrix'
import { cn, downloadBlob, errorMessage, fmtCi, fmtInt, fmtRelative, plural } from '../lib/utils'
import { SeverityBadge } from './findings'
import { UnconfirmedBadge } from './status'
import { Badge, Button, Card, ErrorBox, Loading, Select, Th, useFeedback } from './ui'

/** The project's assessments on several targets, newest first; nothing when there is none. */
export function ComparisonList({ projectId }: { projectId: string }) {
  const { data } = useAllRuns({ project_id: projectId })
  const groups = comparisonGroups(data?.items ?? [])
  if (!groups.length) return null
  return (
    <Card title="Target Comparisons" subtitle="Assessments you ran on several targets at once, each as one table." className="mb-4" bodyClassName="p-0">
      <ul className="max-h-56 overflow-y-auto">
        {groups.map((g) => (
          <li key={g.id} className="border-t border-line first:border-t-0">
            <Link to={`${projectPath(projectId, 'compare')}?group=${g.id}`} className="flex flex-wrap items-baseline gap-x-3 px-4 py-2 text-[13px] hover:bg-surface-2">
              <span className="font-medium">{g.targets.join(' · ')}</span>
              <span className="text-xs text-muted">
                {plural(g.modules, 'module')} · {fmtRelative(g.created)}
              </span>
              {g.active && <Badge tone="accent">Running</Badge>}
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  )
}

function Mark({ cell, explained }: { cell: TargetMatrixCell; explained: boolean }) {
  const vs = cell.vs
  if (!vs || vs.state === 'pending' || vs.state === 'no_rate') return null
  if (vs.state === 'marked') {
    const up = (vs.diff ?? 0) > 0
    const Arrow = up ? ArrowUp : ArrowDown
    return (
      <Badge tone={vs.better === true ? 'ok' : vs.better === false ? 'err' : 'accent'} title="Differs from the reference by more than chance">
        <Arrow className="size-3" aria-hidden="true" />
        {up ? 'Higher' : 'Lower'} by {fmtPp(Math.abs(vs.diff ?? 0), 0).replace('+', '')}
      </Badge>
    )
  }
  if (vs.state === 'unclear')
    return (
      <span className="text-[11px] text-muted" title="The difference could be chance. That is not proof the two behave the same.">
        No Clear Difference{vs.diff ? ` (${fmtPp(vs.diff, 0)})` : ''}
      </span>
    )
  // Why nothing was compared is read, not hovered: a blank would look like "no difference".
  return (
    <span className="block text-[11px] text-warn">
      {vs.state === 'too_few' ? 'Too Few Prompts to Mark' : 'Not Compared'}
      {vs.reason && !explained && <span className="block text-muted">{vs.reason}</span>}
    </span>
  )
}

function Cell({ cell, projectId }: { cell: TargetMatrixCell; projectId: string }) {
  const value = headlineText(cell)
  const open = cell.run_id ? runDetailPath({ id: cell.run_id, project_id: projectId }) : null
  // A run that did not end well says why once: its state and its error, not also the comparison's words.
  const broken = cell.state !== 'completed' && !!cell.reason
  const failureNoted = broken || !!cell.vs?.reason?.startsWith('Too many failed requests')
  const notes = (cell.notes ?? []).filter((n) => !(failureNoted && n.includes('requests failed')))
  const body = (
    <>
      {cell.state !== 'completed' && (
        <span className="block">
          <Badge tone={cell.state === 'failed' ? 'err' : cell.state === 'running' ? 'accent' : cell.state === 'stopped' || cell.state === 'cancelled' || cell.state === 'interrupted' ? 'warn' : 'neutral'}>
            {stateLabel(cell.state)}
          </Badge>
          {cell.state === 'running' && !!cell.progress_total && (
            <span className="ml-1.5 text-[11px] text-muted tabular">
              {fmtInt(cell.progress_done ?? 0)} / {fmtInt(cell.progress_total)}
            </span>
          )}
        </span>
      )}
      {value !== null ? (
        <span className="block">
          <span className="text-[15px] font-semibold tabular">{value}</span>
          {cell.headline?.ci && <span className="ml-1.5 text-[11px] text-muted tabular">{fmtCi(cell.headline.ci)}</span>}
        </span>
      ) : (
        cell.state === 'completed' && <span className="line-clamp-3 text-[12px]">{cell.sentence || 'No Result'}</span>
      )}
    </>
  )
  return (
    <div className="flex flex-col items-start gap-1">
      {open ? (
        <Link to={open} className="block w-full rounded hover:text-accent focus-visible:outline-2 focus-visible:outline-accent" title={cell.sentence || 'Open the run'}>
          {body}
        </Link>
      ) : (
        <div>{body}</div>
      )}
      {cell.reason && cell.state !== 'completed' && <span className="line-clamp-3 text-[11px] text-muted" title={cell.reason}>{cell.reason}</span>}
      <Mark cell={cell} explained={broken} />
      {cell.finding && (
        <span className="flex items-center gap-1.5 text-[11px] text-muted" title={cell.finding.title}>
          <SeverityBadge severity={cell.finding.severity} />
          {cell.finding.count > 1 ? `of ${cell.finding.count} suggested` : 'suggested'}
        </span>
      )}
      {cell.confidence === 'heuristic' && <UnconfirmedBadge />}
      {notes.map((n) => (
        <span key={n} className="text-[11px] text-muted">
          {n}
        </span>
      ))}
    </div>
  )
}

function ModuleName({ row, projectId }: { row: TargetMatrixRow; projectId: string }) {
  const measure = measureLabel(row)
  return (
    <>
      {row.run_ids.length > 1 ? (
        <Link to={`${projectPath(projectId, 'compare')}?ids=${row.run_ids.join(',')}`} className="font-medium hover:text-accent" title="Compare these runs response by response">
          {row.name}
        </Link>
      ) : (
        <span className="font-medium">{row.name}</span>
      )}
      {measure && <span className="block text-[11px] font-normal text-muted">{measure}</span>}
    </>
  )
}

/** One assessment on several targets: modules down, targets across. Fills in while the runs finish. */
export function TargetMatrixView({ group, reference, onReference, projectId }: { group: string; reference: string; onReference: (id: string) => void; projectId: string }) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [stopping, setStopping] = useState<string | null>(null)
  const { data, error } = useQuery({
    queryKey: keys.compareMatrix(group, reference),
    queryFn: () => api.compareMatrix(group, reference || undefined),
    refetchInterval: (q) => (q.state.data?.active ? 3000 : false),
    placeholderData: (old: TargetMatrix | undefined) => (old?.group === group ? old : undefined),
  })
  if (error && !data) return <ErrorBox error={error} />
  if (!data) return <Loading />

  // A Re-Run after an update puts a newer scoring beside older runs.
  const versions = mixedScoring(data.modules.flatMap((m) => Object.values(m.cells).map((c) => ({ module: m.id, summary: c.scoring ?? {} }))))
  const activeRuns = (targetId: string) =>
    data.modules.flatMap((m) => {
      const c = m.cells[targetId]
      return c.run_id && (c.state === 'queued' || c.state === 'running') ? [c.run_id] : []
    })
  const stop = async (targetId: string, name: string) => {
    const ids = activeRuns(targetId)
    if (!(await confirm({ title: `Stop the Runs Against ${name}?`, body: `Cancels its ${ids.length} unfinished ${ids.length === 1 ? 'run' : 'runs'}. The other targets go on.`, confirmLabel: 'Stop Runs', danger: true }))) return
    setStopping(targetId)
    try {
      // Last first: a queued run must not start because the one ahead of it was cancelled.
      for (const id of [...ids].reverse()) await api.runs.cancel(id)
    } catch (e) {
      toast(`Could not stop the runs: ${errorMessage(e)}`, 'err')
    } finally {
      setStopping(null)
      void qc.invalidateQueries({ queryKey: keys.compare })
      // The run lists, the overview's counts and the sidebar's badge show them as stopped at once.
      void invalidateRuns(qc)
    }
  }
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(matrixMarkdown(data))
      toast('Table copied as Markdown', 'ok')
    } catch {
      toast('The browser did not allow copying to the clipboard', 'err')
    }
  }

  return (
    <Card
      title="Target Comparison"
      subtitle="Each cell is a run's headline result with its 95% interval and the most severe finding it suggests. A module name compares its runs response by response; a cell opens its run."
      bodyClassName="p-0"
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2">
        <Select className="w-full max-w-xs" aria-label="Reference target" value={data.reference ?? ''} onChange={(e) => onReference(e.target.value)} title="The target every other target is compared with">
          {data.targets.map((t) => (
            <option key={t.id} value={t.id}>
              Compare With: {t.name}
            </option>
          ))}
        </Select>
        <span className="flex-1" />
        <Button size="sm" icon={<Copy className="size-3.5" />} onClick={copy}>
          Copy as Markdown
        </Button>
        <Button size="sm" icon={<Download className="size-3.5" />} onClick={() => downloadBlob(new Blob([matrixCsv(data)], { type: 'text/csv;charset=utf-8' }), `target_comparison_${group}.csv`)}>
          Download CSV
        </Button>
      </div>
      {versions && (
        <p className="border-b border-line bg-warn-soft px-4 py-2 text-xs text-warn">
          Summarised by {versions} of Vaelqairn: their rules for verdicts can differ. Recompute the older summaries (Runs page) before you compare rates.
        </p>
      )}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region must be focusable so keys can scroll it */}
      <div className="max-h-[70vh] overflow-auto" role="region" aria-label="Target comparison table" tabIndex={0}>
        <table className="w-full border-separate border-spacing-0 text-[12.5px]">
          <thead>
            <tr>
              <Th className="sticky top-0 left-0 z-20 w-32 min-w-32 border-r border-b border-line sm:w-56 sm:min-w-56">Module</Th>
              {data.targets.map((t) => (
                <Th key={t.id} className="sticky top-0 z-10 min-w-44 border-b border-line align-top text-[12px] tracking-normal whitespace-normal text-fg normal-case">
                  <span className="mr-1.5">{t.name}</span>
                  {t.id === data.reference && <Badge>Reference</Badge>}
                  {activeRuns(t.id).length > 0 && (
                    <Button size="sm" className="mt-1 flex" loading={stopping === t.id} icon={<Square className="size-3" />} onClick={() => stop(t.id, t.name)}>
                      Stop Runs
                    </Button>
                  )}
                </Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.modules.map((row) => (
              <tr key={row.id}>
                <th scope="row" className="sticky left-0 z-10 w-32 min-w-32 border-r border-b border-line bg-surface px-3 py-2 text-left align-top sm:w-56 sm:min-w-56">
                  <ModuleName row={row} projectId={projectId} />
                </th>
                {data.targets.map((t) => (
                  <td key={t.id} className={cn('border-b border-line px-3 py-2 align-top', t.id === data.reference && 'bg-surface-2/50')}>
                    <Cell cell={row.cells[t.id]} projectId={projectId} />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-line px-4 py-2 text-xs text-muted">{marksExplained(data)}</p>
    </Card>
  )
}
