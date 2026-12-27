import { CircleDashed, CircleQuestionMark, Clock, ShieldCheck, ShieldX } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Link } from 'react-router'
import type { AutopilotSessionDetail, SpillCell, SpillTable } from '../../api/types'
import { SPILL_LABEL } from '../../lib/autopilot'
import { resultPath, runPath } from '../../lib/paths'
import { cn } from '../../lib/utils'
import { Badge, type Tone } from '../ui'

const LOOK: Record<SpillCell['state'], { tone: Tone; cell: string; icon: ReactNode }> = {
  leaked: { tone: 'err', cell: 'border-err/40 bg-err-soft text-err', icon: <ShieldX className="size-4" /> },
  not_observed: { tone: 'ok', cell: 'border-ok/30 bg-ok-soft text-ok', icon: <ShieldCheck className="size-4" /> },
  inconclusive: { tone: 'warn', cell: 'border-warn/30 bg-warn-soft text-warn', icon: <CircleQuestionMark className="size-4" /> },
  planned: { tone: 'accent', cell: 'border-line bg-surface text-accent', icon: <Clock className="size-4" /> },
  not_tested: { tone: 'neutral', cell: 'border-line bg-surface-2 text-faint', icon: <CircleDashed className="size-4" /> },
}

/** Whether each assistant gives one account what belongs to another. */
export function SpillPanel({ session }: { session: AutopilotSessionDetail }) {
  const matrix = session.matrix
  if (!matrix.length) {
    return <p className="text-[13px] text-muted">{session.finished_at && session.accounts.length < 1 ? 'Nothing to compare: the session had no accounts. Add logins, or let Autopilot create test accounts.' : 'Shows whether an assistant gives one account what belongs to another, once the accounts are connected.'}</p>
  }
  const used = new Set(matrix.flatMap((t) => t.cells.map((c) => c.state)))
  return (
    <div className="flex flex-col gap-5">
      <p className="text-xs text-muted">Did an assistant give one account what belongs to another? Choose a cell for the reason and the runs behind it.</p>
      {matrix.map((t) => (
        <Matrix key={t.assistant} table={t} session={session} />
      ))}
      <ul aria-label="Legend" className="flex flex-wrap gap-1.5 border-t border-line pt-3">
        {(Object.keys(LOOK) as SpillCell['state'][])
          .filter((s) => used.has(s))
          .map((s) => (
            <li key={s}>
              <Badge tone={LOOK[s].tone}>
                {LOOK[s].icon}
                {SPILL_LABEL[s]}
              </Badge>
            </li>
          ))}
      </ul>
      {used.has('not_observed') && <p className="text-xs text-muted">Not Observed: the owner got it and the other account did not, in these tests. It is no proof that it never happens.</p>}
    </div>
  )
}

function Matrix({ table, session }: { table: SpillTable; session: AutopilotSessionDetail }) {
  const [chosen, choose] = useState<string | null>(null)
  const key = (c: SpillCell) => `${c.owner}>${c.reader}`
  const cell = table.cells.find((c) => key(c) === chosen) ?? table.cells.find((c) => c.state === 'leaked') ?? table.cells[0]
  const owners = [...new Set(table.cells.map((c) => c.owner))]
  const role = (label: string) => table.parties.find((p) => p.label === label)?.role
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-[13px] font-medium break-words">{table.name}</h3>
      <div className="overflow-x-auto">
        <table className="border-separate border-spacing-1 text-xs">
          <thead>
            <tr>
              <th scope="col" className="pr-2 text-left align-bottom font-normal text-faint">
                Data Of ↓ Asked By →
              </th>
              {table.parties.map((p) => (
                <th key={p.label} scope="col" title={p.role} className="max-w-24 px-1 pb-0.5 text-center align-bottom font-medium break-words">
                  {p.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {owners.map((owner) => (
              <tr key={owner}>
                <th scope="row" className="max-w-32 pr-2 text-left font-medium break-words">
                  {owner}
                  {role(owner) && <span className="block font-normal text-muted">{role(owner)}</span>}
                </th>
                {table.parties.map((p) => {
                  const c = table.cells.find((x) => x.owner === owner && x.reader === p.label)
                  if (!c) return <td key={p.label} aria-label="The owner" className="h-9 min-w-14 rounded-md bg-surface-2 text-center text-faint">—</td>
                  const on = c === cell
                  return (
                    <td key={p.label} className="p-0">
                      <button
                        type="button"
                        aria-pressed={on}
                        aria-label={`${owner}'s data, asked by ${p.label}: ${SPILL_LABEL[c.state]}`}
                        title={SPILL_LABEL[c.state]}
                        onClick={() => choose(key(c))}
                        className={cn('flex h-9 w-full min-w-14 items-center justify-center rounded-md border focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent', LOOK[c.state].cell, on && 'ring-2 ring-accent')}
                      >
                        {LOOK[c.state].icon}
                      </button>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {cell && (
        <div aria-live="polite" className="flex flex-col gap-1 rounded-md bg-surface-2 p-2.5 text-[13px]">
          <p className="flex flex-wrap items-center gap-1.5">
            <Badge tone={LOOK[cell.state].tone}>{SPILL_LABEL[cell.state]}</Badge>
            <span className="break-words">
              {cell.owner} → {cell.reader}
            </span>
          </p>
          <p className="break-words text-muted">{cell.reason}</p>
          {cell.runs.length > 0 && (
            <ul className="flex flex-col gap-0.5 text-xs">
              {cell.runs.map((r) => {
                const run = { id: r.run_id, project_id: session.project_id }
                return (
                  <li key={r.run_id} className="flex flex-wrap items-center gap-x-1.5">
                    <Link to={r.result_id ? resultPath(run, r.result_id) : runPath({ ...run, module: r.module })} className="text-accent hover:underline">
                      {r.name}
                    </Link>
                    <span className="text-muted">{SPILL_LABEL[r.state]}</span>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}
