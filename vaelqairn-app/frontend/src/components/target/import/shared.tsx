/** What several steps of the import show. */
import { TriangleAlert } from 'lucide-react'
import { mapNames } from '../../../lib/targetConfig'
import { cn } from '../../../lib/utils'

export const CONNECTOR_LABEL: Record<string, string> = {
  http_chat: 'HTTP Chat (Declarative)',
  openai_chat: 'OpenAI-Compatible Chat',
  openai_responses: 'OpenAI Responses API',
  anthropic: 'Anthropic (Claude)',
  ws_chat: 'WebSocket Chat',
}
export const ID_FORMAT_LABEL: Record<string, string> = { token: 'Token', uuid: 'UUID', hex: 'Hex (32 Digits)' }

/** Whether the second message of a conversation is not sent like the first. */
export function continuesDifferently(config: Record<string, unknown>): boolean {
  const next = config.next_message as { url?: string } | null | undefined
  return !!next?.url || mapNames(config, 'remember').length > 0
}

/** A definition-list row naming secret entries (cookies, secret headers) without their values. */
export function SecretNames({ label, names, note }: { label: string; names: string[]; note: string }) {
  if (!names.length) return null
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0">
        <span className="font-mono">{names.join(', ')}</span>
        <span className="text-muted"> · {note}</span>
      </dd>
    </>
  )
}

export function Warnings({ items, tone = 'warn' }: { items: string[]; tone?: 'warn' | 'info' }) {
  return (
    <ul className={cn('flex flex-col gap-1.5 rounded-md border px-3 py-2 text-[12.5px]', tone === 'warn' ? 'border-warn/30 bg-warn-soft' : 'border-info/30 bg-info-soft')}>
      {items.map((w, i) => (
        <li key={i} className="flex gap-2">
          <TriangleAlert className={cn('mt-0.5 size-3.5 shrink-0', tone === 'warn' ? 'text-warn' : 'text-info')} />
          <span>{w}</span>
        </li>
      ))}
    </ul>
  )
}

/* ------------------------------------------------------------------ learn */
