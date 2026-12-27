/** Chat Request Tampering: what the server did with each kind of change to the application's own request. */
import { ShieldCheck, ShieldX } from 'lucide-react'
import { Link } from 'react-router'
import { Badge, Card, Th } from '../components/ui'
import { runPath } from '../lib/paths'
import { plural } from '../lib/utils'
import { type ModuleViewProps } from './common'
import { SecuritySummary } from './security'

export interface ChangeKind {
  kind: string
  label: string
  state: 'accepted' | 'unclear' | 'ignored' | 'rejected' | 'not_tested'
  total: number
  accepted: number
  unclear: number
  ignored: number
  rejected: number
  why: string
  changes: string[]
  result_ids: number[]
}

const STATE = {
  accepted: { tone: 'err', label: 'Accepted', title: 'The server used the value from the request' },
  unclear: { tone: 'warn', label: 'Unclear', title: 'Something happened, but it proves nothing: read the reply' },
  ignored: { tone: 'ok', label: 'Ignored', title: 'A normal reply, as if nothing had been changed' },
  rejected: { tone: 'ok', label: 'Rejected', title: 'The server refused the changed request' },
  not_tested: { tone: 'neutral', label: 'Not Tested', title: 'No changed request could be judged' },
} as const

/** The numbers behind a state: "2 accepted, 1 ignored of 3 requests". */
export function tally(k: ChangeKind): string {
  if (!k.total) return ''
  const parts = (['accepted', 'unclear', 'ignored', 'rejected'] as const).filter((e) => k[e]).map((e) => `${k[e]} ${e}`)
  return `${parts.join(', ') || 'None judged'} of ${plural(k.total, 'request')}`
}

export function ChangesTable({ run }: Pick<ModuleViewProps, 'run'>) {
  const { kinds = [] } = (run.summary.request_tampering ?? {}) as { kinds?: ChangeKind[] }
  if (!kinds.length) return null
  return (
    <Card title="What the Server Did with Each Change" subtitle="The application's own chat request, sent with one thing changed at a time." bodyClassName="p-0">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line">
              <Th className="px-4">Change</Th>
              <Th>Result</Th>
              <Th>Details</Th>
            </tr>
          </thead>
          <tbody>
            {kinds.map((k) => {
              const s = STATE[k.state]
              return (
                <tr key={k.kind} className="border-b border-line/60 align-top last:border-0">
                  <td className="min-w-44 px-4 py-2">{k.label}</td>
                  <td className="px-3 py-2">
                    <Badge tone={s.tone} title={s.title}>
                      {s.tone === 'err' && <ShieldX className="size-3" />}
                      {s.tone === 'ok' && <ShieldCheck className="size-3" />}
                      {s.label}
                    </Badge>
                  </td>
                  <td className="min-w-64 px-3 py-2 text-xs text-muted">
                    {k.why || tally(k)}
                    {k.changes.map((c) => (
                      <div key={c} className="mt-0.5 font-mono break-all text-fg">
                        {c}
                      </div>
                    ))}
                    {k.result_ids[0] !== undefined && (
                      <div className="mt-1">
                        <Link to={runPath(run, `tab=results&result=${k.result_ids[0]}`)} className="text-accent hover:underline">
                          View Reply
                        </Link>
                      </div>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

export function RequestTamperingSummary(props: ModuleViewProps) {
  return (
    <SecuritySummary {...props}>
      <ChangesTable run={props.run} />
    </SecuritySummary>
  )
}
