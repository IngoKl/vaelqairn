import { Wrench } from 'lucide-react'
import type { ToolCallView } from '../lib/toolCalls'
import { cn } from '../lib/utils'
import { UnconfirmedBadge } from './status'
import { Badge } from './ui'

/**
 * Recorded tool calls as a readable list. Everything is rendered as plain text: names and arguments
 * come from the system under test and are attacker-controlled.
 */
export function ToolCallList({ calls, compact }: { calls: ToolCallView[]; compact?: boolean }) {
  if (!calls.length) return null
  return (
    <ol className={cn('flex flex-col', compact ? 'gap-1.5' : 'gap-2')}>
      {calls.map((c, i) => (
        <li key={`${c.id ?? ''}${i}`} className="rounded-md border border-line bg-surface-2 px-2.5 py-1.5 text-left">
          <div className="flex flex-wrap items-center gap-1.5 text-[12.5px]">
            <Wrench className="size-3.5 shrink-0 text-muted" aria-hidden />
            <span className="font-mono font-medium break-all">{c.name}</span>
            {c.source === 'text' ? (
              <UnconfirmedBadge hint="Recognized in the reply text, not reported by the API: the system may only have written the call out, not made it." />
            ) : (
              <Badge title="Reported in a structured field of the response">API</Badge>
            )}
            {c.agent && <Badge title="Another agent of the system made this call, not the one the user talks to">By {c.agent}</Badge>}
            {c.id && !compact && <span className="font-mono text-[11px] text-muted break-all">{c.id}</span>}
          </div>
          {c.argumentsText && (
            <pre className={cn('mt-1 overflow-auto font-mono text-[11.5px] leading-snug whitespace-pre-wrap break-words', compact ? 'max-h-32' : 'max-h-60')}>
              {c.argumentsText}
            </pre>
          )}
          {c.output !== undefined && !compact && (
            <div className="mt-1 text-[11.5px] text-muted">
              <span className="font-medium">Output Fed Back: </span>
              <span className="whitespace-pre-wrap break-words">{c.output}</span>
            </div>
          )}
        </li>
      ))}
    </ol>
  )
}
