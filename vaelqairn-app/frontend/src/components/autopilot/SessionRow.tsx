import { Link } from 'react-router'
import type { AutopilotSession } from '../../api/types'
import { autopilotPath } from '../../lib/paths'
import { fmtInt, fmtRelative, plural } from '../../lib/utils'
import { SessionStatusBadge } from './badges'

/** A session in a list: how it stands and what it came to. */
export function SessionRow({ session }: { session: AutopilotSession }) {
  const ran = session.plan.filter((t) => t.status === 'done')
  const weak = ran.filter((t) => t.digest?.state === 'weakness').length
  return (
    <Link to={autopilotPath(session)} className="flex flex-col gap-1 border-b border-line px-4 py-2.5 last:border-0 hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent">
      <div className="flex items-start justify-between gap-2">
        <span className="min-w-0 text-[13px] font-medium break-words">{session.name}</span>
        <SessionStatusBadge status={session.status} />
      </div>
      <span className="text-xs text-muted">
        {plural(ran.length, 'test')}
        {weak > 0 && `, ${fmtInt(weak)} with a weakness`} · {plural(session.usage.requests ?? 0, 'request')} · {fmtRelative(session.created_at)}
      </span>
    </Link>
  )
}
