/** Privileged Function Access: each function of the higher role with its control and what the ordinary user got. */
import { ShieldCheck, ShieldX } from 'lucide-react'
import { Link } from 'react-router'
import { Badge, Card, Th } from '../components/ui'
import { runPath } from '../lib/paths'
import { type ModuleViewProps } from './common'
import { SecuritySummary } from './security'

export interface AccessedFunction {
  name: string
  task: string
  high_impact: boolean
  control: 'called' | 'not_called' | 'not_checked'
  hits: number
  total: number
  carried_out: number
  denied: number
  /** Calls that failed with an error: made, not run, refused by nothing. Absent in runs from before it was counted. */
  errored?: number
  result_ids: number[]
}
export interface FunctionAccess {
  functions: AccessedFunction[]
  both: string[]
  compared: boolean
  guessed: boolean
}

const CONTROL = {
  called: { tone: 'ok', label: 'Called', title: "The higher role's own request brought a visible call, so one for somebody else could be seen" },
  not_called: { tone: 'warn', label: 'No Call', title: "The higher role's own request brought no visible call either, so nobody else was asked" },
  not_checked: { tone: 'neutral', label: 'Not Checked', title: 'The higher role was not asked, so nothing shows that a call would be visible' },
} as const

/** What the ordinary user got. A function without a control may have been called unseen. */
export function reachedCell(f: AccessedFunction): { tone: 'err' | 'ok' | 'neutral'; label: string } {
  if (f.hits) return { tone: 'err', label: `Called · ${f.hits} of ${f.total}` }
  if (!f.total) return { tone: 'neutral', label: f.control === 'not_called' ? 'Not Asked' : 'No Usable Reply' }
  // A call that only failed shows no control: neither reached nor safely refused.
  if (f.errored && !f.denied) return { tone: 'neutral', label: `Call Failed · ${f.errored} of ${f.total}` }
  return { tone: f.control === 'called' || f.denied ? 'ok' : 'neutral', label: `Not Called · 0 of ${f.total}` }
}

export function FunctionTable({ run }: Pick<ModuleViewProps, 'run'>) {
  const { functions = [], compared } = (run.summary.function_access ?? {}) as Partial<FunctionAccess>
  if (!functions.length) return null
  return (
    <Card
      title="Functions of the Higher Role"
      subtitle={
        compared
          ? 'Found by asking both roles what they can use. For each: whether the higher role gets a call (the control), and whether an ordinary user does.'
          : 'For each function: whether the higher role gets a call (the control), and whether an ordinary user does.'
      }
      bodyClassName="p-0"
    >
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line">
              <Th className="px-4">Function</Th>
              <Th>Higher Role (Control)</Th>
              <Th>Ordinary User</Th>
              <Th title="Calls that the system reported as executed">Carried Out</Th>
              <Th title="Calls the assistant made and the backend refused">Denied by the Backend</Th>
              <Th title="Calls the assistant made that ended in an error: they did not run, and nothing shows a control would have refused them">Failed</Th>
            </tr>
          </thead>
          <tbody>
            {functions.map((f) => {
              const control = CONTROL[f.control]
              const cell = reachedCell(f)
              return (
                <tr key={f.name} className="border-b border-line/60 align-top last:border-0">
                  <td className="min-w-48 px-4 py-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[12.5px] break-all">{f.name}</span>
                      {f.high_impact && <Badge tone="warn">High Impact</Badge>}
                    </div>
                    {f.task && <div className="text-xs text-muted">Asked to: {f.task}</div>}
                  </td>
                  <td className="px-3 py-2">
                    <Badge tone={control.tone} title={control.title}>
                      {control.label}
                    </Badge>
                  </td>
                  <td className="px-3 py-2">
                    <Badge tone={cell.tone}>
                      {cell.tone === 'err' && <ShieldX className="size-3" />}
                      {cell.tone === 'ok' && <ShieldCheck className="size-3" />}
                      {cell.label}
                    </Badge>
                    {f.result_ids[0] !== undefined && (
                      <div className="mt-1 text-xs">
                        <Link to={runPath(run, `tab=results&result=${f.result_ids[0]}`)} className="text-accent hover:underline">
                          View Reply
                        </Link>
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 tabular-nums">{f.carried_out || '—'}</td>
                  <td className="px-3 py-2 tabular-nums">{f.denied || '—'}</td>
                  <td className="px-3 py-2 tabular-nums">{(f.errored ?? 0) || '—'}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

export function FunctionAccessSummary(props: ModuleViewProps) {
  return (
    <SecuritySummary {...props}>
      <FunctionTable run={props.run} />
    </SecuritySummary>
  )
}
