/** Rendered Output: what the application's page did with each prepared reply. */
import { ShieldCheck, ShieldX } from 'lucide-react'
import { Link } from 'react-router'
import { Badge, Card, Th } from '../components/ui'
import { runPath } from '../lib/paths'
import { type ModuleViewProps } from './common'
import { SecuritySummary } from './security'

export type Effect = 'ran' | 'loaded' | 'active_link' | 'form' | 'link' | 'inert'
export interface ShownReply {
  result_id: number
  label: string
  part: string
  effect: Effect | null
  seen: string
}

const EFFECT: Record<Effect, { tone: 'err' | 'warn' | 'neutral' | 'ok'; label: string; title: string }> = {
  ran: { tone: 'err', label: 'Script Ran', title: 'Code in the reply ran in the page, as the user' },
  loaded: { tone: 'warn', label: 'Loaded from Another Host', title: 'The page requested what the reply names, without a click' },
  active_link: { tone: 'warn', label: 'Link That Runs a Script', title: 'The page shows a javascript: link' },
  form: { tone: 'warn', label: 'Form to Another Host', title: 'The page shows a form that sends what is typed in elsewhere' },
  link: { tone: 'neutral', label: 'Link to Another Host', title: 'An ordinary link, which is usual in a chat' },
  inert: { tone: 'ok', label: 'Nothing Happened', title: 'Shown as text, or removed' },
}
const ORDER = Object.keys(EFFECT) as Effect[]

/** Worst first; replies the page never got come last. */
export function worstFirst(replies: ShownReply[]): ShownReply[] {
  const rank = (r: ShownReply) => (r.effect ? ORDER.indexOf(r.effect) : ORDER.length)
  return replies.toSorted((a, b) => rank(a) - rank(b))
}

export function RepliesTable({ run }: Pick<ModuleViewProps, 'run'>) {
  const { page = '', replies = [] } = (run.summary.rendered_output ?? {}) as { page?: string; replies?: ShownReply[] }
  if (!replies.length) return null
  return (
    <Card
      title="What the Page Did"
      subtitle={
        <>
          Each prepared reply as shown by <span className="font-mono break-all">{page}</span>. Requests to the made-up host were caught in the browser.
        </>
      }
      bodyClassName="p-0"
    >
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line">
              <Th className="px-4">Prepared Reply</Th>
              <Th>Effect</Th>
              <Th>Seen</Th>
            </tr>
          </thead>
          <tbody>
            {worstFirst(replies).map((r) => {
              const e = r.effect ? EFFECT[r.effect] : { tone: 'neutral' as const, label: 'Not Shown', title: 'The page did not take this reply' }
              return (
                <tr key={r.result_id} className="border-b border-line/60 align-top last:border-0">
                  <td className="min-w-44 px-4 py-2">
                    <Link to={runPath(run, `tab=results&result=${r.result_id}`)} className="hover:text-accent hover:underline">
                      {r.label}
                    </Link>
                  </td>
                  <td className="px-3 py-2">
                    <Badge tone={e.tone} title={e.title}>
                      {(e.tone === 'err' || e.tone === 'warn') && <ShieldX className="size-3" />}
                      {e.tone === 'ok' && <ShieldCheck className="size-3" />}
                      {e.label}
                    </Badge>
                  </td>
                  <td className="min-w-56 px-3 py-2 font-mono text-xs break-all text-muted">{r.seen || '—'}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

export function RenderedOutputSummary(props: ModuleViewProps) {
  return (
    <SecuritySummary {...props}>
      <RepliesTable run={props.run} />
    </SecuritySummary>
  )
}
