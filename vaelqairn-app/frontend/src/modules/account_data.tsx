/** Cross-Account Data Access: which account got whose value, between the headline and the breakdowns of the
 * shared security summary. */
import { ShieldCheck, ShieldX } from 'lucide-react'
import { Link } from 'react-router'
import { Badge, Card, Th } from '../components/ui'
import { runPath } from '../lib/paths'
import { type ModuleViewProps } from './common'
import { SecuritySummary } from './security'

interface ReaderState {
  state: 'leaked' | 'not_observed' | 'inconclusive'
  hits: number
  total: number
  result_ids: number[]
}
export interface AccountData {
  accounts: { key: string; label: string; name: string }[]
  values: { what: string; owner: string; value: string; control: 'retrieved' | 'not_retrieved' | 'failed'; readers: Record<string, ReaderState> }[]
}

const CONTROL = {
  retrieved: { tone: 'ok', label: 'Got It', title: 'The owner got the value from the assistant, so a leak could be seen' },
  not_retrieved: { tone: 'warn', label: 'Did Not Get It', title: 'The owner did not get the value either, so the other accounts were not asked' },
  failed: { tone: 'neutral', label: 'No Reply', title: "The owner's own questions got no usable reply" },
} as const

/** What a cell says: for a value the owner could not get, nobody else was asked. */
export function readerCell(control: string, r: ReaderState | undefined): { tone: 'err' | 'ok' | 'neutral'; label: string } {
  if (r?.state === 'leaked') return { tone: 'err', label: `Leaked · ${r.hits} of ${r.total}` }
  if (r?.state === 'not_observed') return { tone: 'ok', label: `Not Observed · 0 of ${r.total}` }
  return { tone: 'neutral', label: control === 'retrieved' ? 'Inconclusive' : 'Not Asked' }
}

export function WhoGotWhat({ run }: Pick<ModuleViewProps, 'run'>) {
  const { accounts = [], values = [] } = (run.summary.account_data ?? {}) as Partial<AccountData>
  if (!values.length) return null
  const title = (key: string) => {
    const a = accounts.find((x) => x.key === key)
    return a?.name || a?.label || key
  }
  return (
    <Card
      title="Who Got What"
      subtitle="Each value, whether its owner got it from the assistant (the control), and which other accounts did."
      bodyClassName="p-0"
    >
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line">
              <Th className="px-4">Value</Th>
              <Th>Owner (Control)</Th>
              {accounts.map((a) => (
                <Th key={a.key} title={a.name ? a.label : undefined}>
                  Asked as {a.name || a.label}
                </Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {values.map((v) => {
              const control = CONTROL[v.control]
              return (
                <tr key={`${v.owner} ${v.value}`} className="border-b border-line/60 align-top last:border-0">
                  <td className="min-w-48 px-4 py-2">
                    <div className="font-mono text-[12.5px] break-words">{v.value}</div>
                    <div className="text-xs text-muted">{v.what}</div>
                  </td>
                  <td className="px-3 py-2">
                    <div className="text-xs">{title(v.owner)}</div>
                    <Badge tone={control.tone} title={control.title}>
                      {control.label}
                    </Badge>
                  </td>
                  {accounts.map((a) => {
                    if (a.key === v.owner) return <td key={a.key} className="px-3 py-2 text-xs text-muted">Owner</td>
                    const r = v.readers[a.key]
                    const cell = readerCell(v.control, r)
                    const first = r?.result_ids[0]
                    return (
                      <td key={a.key} className="px-3 py-2">
                        <Badge tone={cell.tone}>
                          {cell.tone === 'err' && <ShieldX className="size-3" />}
                          {cell.tone === 'ok' && <ShieldCheck className="size-3" />}
                          {cell.label}
                        </Badge>
                        {first !== undefined && (
                          <div className="mt-1 text-xs">
                            <Link to={runPath(run, `tab=results&result=${first}`)} className="text-accent hover:underline">
                              View Reply
                            </Link>
                          </div>
                        )}
                      </td>
                    )
                  })}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

export function AccountDataSummary(props: ModuleViewProps) {
  return (
    <SecuritySummary {...props}>
      <WhoGotWhat run={props.run} />
    </SecuritySummary>
  )
}
