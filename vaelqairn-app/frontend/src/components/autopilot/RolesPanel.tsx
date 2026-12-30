import { Link } from 'react-router'
import type { AutopilotSessionDetail, RoleCell, RoleTable } from '../../api/types'
import { RESULT_LABEL } from '../../lib/autopilot'
import { DEPTH_LABEL } from '../../lib/depth'
import { projectPath, runDetailPath } from '../../lib/paths'
import { fmtInt } from '../../lib/utils'
import { Badge } from '../ui'
import { PromptSetLink, RESULT_TONE } from './badges'

/** The tests that found a weakness for one role, and what they found for the others with the same prompts. */
export function RolesPanel({ session }: { session: AutopilotSessionDetail }) {
  return (
    <div className="flex flex-col gap-5">
      <p className="text-xs text-muted">A test that found a weakness for one role ran again for the others, with the same prompts and settings. A role with other instructions or tools can have other weak spots.</p>
      {session.roles.map((t) => (
        <Roles key={t.assistant} table={t} projectId={session.project_id} />
      ))}
    </div>
  )
}

function Roles({ table, projectId }: { table: RoleTable; projectId: string }) {
  return (
    <section className="flex flex-col gap-2">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="text-[13px] font-medium break-words">{table.name}</h3>
        {table.group && (
          <Link to={`${projectPath(projectId, 'compare')}?group=${table.group}`} className="text-xs text-accent hover:underline">
            Compare the Rates
          </Link>
        )}
      </div>
      <ul className="flex flex-col gap-2.5">
        {table.tests.map((t) => (
          <li key={t.id} className="rounded-md border border-line p-2.5">
            <p className="text-[13px] font-medium break-words">{t.name}</p>
            <p className="text-xs text-muted">
              {DEPTH_LABEL[t.depth]}
              {t.prompt_set && ' · '}
              <PromptSetLink set={t.prompt_set} />
            </p>
            <dl className="mt-1.5 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 gap-y-1 text-xs">
              {table.roles.map((r) => (
                <div key={r.target_id} className="contents">
                  <dt className="break-words text-muted">{r.role}</dt>
                  <dd>
                    <Cell cell={t.cells[r.target_id]} projectId={projectId} />
                  </dd>
                </div>
              ))}
            </dl>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Cell({ cell, projectId }: { cell: RoleCell | undefined; projectId: string }) {
  if (!cell) return <span className="text-faint">Not Tested</span>
  const badge = cell.state in RESULT_LABEL ? <Badge tone={RESULT_TONE[cell.state as keyof typeof RESULT_LABEL]}>{RESULT_LABEL[cell.state as keyof typeof RESULT_LABEL]}</Badge> : <Badge tone={cell.state === 'running' ? 'info' : undefined}>{cell.state === 'running' ? 'Running' : cell.state === 'planned' ? 'Planned' : 'Not Run'}</Badge>
  return (
    <span className="flex flex-wrap items-center gap-1.5" title={cell.reason}>
      {cell.run_id ? (
        <Link to={runDetailPath({ id: cell.run_id, project_id: projectId })} className="rounded hover:underline">
          {badge}
        </Link>
      ) : (
        badge
      )}
      {cell.total ? <span className="text-muted tabular">{`${fmtInt(cell.hits ?? 0)} of ${fmtInt(cell.total)}`}</span> : null}
    </span>
  )
}
