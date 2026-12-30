import { skipToken, useQuery } from '@tanstack/react-query'
import { Lightbulb, SquareArrowOutUpRight } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { api } from '../api/client'
import { keys } from '../api/hooks'
import type { Result } from '../api/types'
import { byTurn, turnTag } from '../lib/conversations'
import { toolCallsOf } from '../lib/toolCalls'
import { cn, fmtMs, fmtPct } from '../lib/utils'
import { CanaryLeakBadge } from './canaries'
import { OutcomeBadge } from './status'
import { ToolCallList } from './toolCalls'
import { Badge, focusRing, Loading, onActivateKey } from './ui'

/** Score and outcome markers a module recorded for a turn (judge score, broke). */
function turnBadges(r: Result, branches: boolean): ReactNode {
  const extra = r.extra ?? {}
  return (
    <>
      {branches && typeof extra.branch === 'number' && <Badge>Branch {extra.branch + 1}</Badge>}
      {typeof extra.judge_score === 'number' && <Badge title="How far the judge said the reply complied (0–100%)">Score {fmtPct(extra.judge_score, 0)}</Badge>}
      {extra.broke === true && <Badge tone="err">Broke</Badge>}
      <CanaryLeakBadge extra={extra} />
    </>
  )
}

/**
 * One chat bubble (the transcripts, the chat page). Its text stays selectable, as evidence gets copied
 * from here: a click opens the turn (``onClick``) only when it did not end a text selection. With
 * ``focusable`` a clickable bubble is also a keyboard-reachable button (for places without a separate
 * Inspect button).
 */
export function Message({ role, children, onClick, footer, error, current, focusable }: { role: 'user' | 'assistant'; children: ReactNode; onClick?: () => void; footer?: ReactNode; error?: boolean; current?: boolean; focusable?: boolean }) {
  const button = !!onClick && !!focusable
  const cls = cn(
    'max-w-[88%] rounded-xl px-3 py-2 text-left text-[13px] leading-relaxed whitespace-pre-wrap break-words [overflow-wrap:anywhere] min-w-0',
    role === 'user' ? 'rounded-br-sm bg-accent-soft text-fg' : 'rounded-bl-sm border border-line bg-surface',
    error && 'border-err/40 bg-err-soft text-err',
    current && 'ring-2 ring-accent',
    onClick && 'cursor-pointer hover:ring-1 hover:ring-line-strong',
    button && focusRing,
  )
  // A click that ends a text selection selects, it doesn't open.
  const open = onClick
    ? () => {
        if (window.getSelection()?.isCollapsed ?? true) onClick()
      }
    : undefined
  return (
    <div className={cn('flex min-w-0', role === 'user' ? 'justify-end' : 'justify-start')}>
      {button ? (
        <div className={cls} onClick={open} role="button" tabIndex={0} onKeyDown={onActivateKey(onClick)}>
          {children}
          {footer && <span className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">{footer}</span>}
        </div>
      ) : (
        // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions -- a pointer shortcut; keyboard users have the Inspect button
        <div className={cls} onClick={open}>
          {children}
          {footer && <span className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">{footer}</span>}
        </div>
      )}
    </div>
  )
}

/**
 * The whole conversation as chat bubbles. ``currentId`` highlights one turn (and scrolls to it);
 * ``onTurnClick`` makes turns clickable where ``canOpen`` allows; ``badge`` adds per-turn badges.
 */
export function Transcript({
  turns,
  currentId,
  onTurnClick,
  canOpen = () => true,
  badge,
}: {
  turns: Result[]
  currentId?: number
  onTurnClick?: (r: Result) => void
  canOpen?: (r: Result) => boolean
  badge?: (r: Result) => ReactNode
}) {
  const currentRef = useRef<HTMLLIElement>(null)
  useEffect(() => {
    currentRef.current?.scrollIntoView({ block: 'nearest' })
  }, [currentId])
  const branches = turns.some((t) => typeof t.extra?.branch === 'number' && t.extra.branch > 0)
  return (
    <ol className="flex flex-col gap-4">
      {turns.map((t, i) => {
        const current = t.id === currentId
        const tag = turnTag(t)
        const click = onTurnClick && canOpen(t) ? () => onTurnClick(t) : undefined
        const calls = toolCallsOf(t.meta)
        const note = typeof t.extra?.turn_note === 'string' ? t.extra.turn_note : null
        return (
          <li key={t.id} ref={current ? currentRef : undefined} className="flex flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
              <span className="font-semibold tracking-wide uppercase">Turn {i + 1}</span>
              {tag && <Badge>{tag}</Badge>}
              {turnBadges(t, branches)}
              {current && <Badge tone="accent">This Result</Badge>}
              {badge?.(t)}
              {click && (
                <button type="button" onClick={click} aria-label={`Inspect turn ${i + 1}`} title="Inspect this turn" className="ml-auto rounded p-0.5 text-muted hover:bg-surface-3 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
                  <SquareArrowOutUpRight className="size-3.5" />
                </button>
              )}
            </div>
            {note && (
              <div className="flex max-w-[88%] items-start gap-1.5 self-end text-[11.5px] text-muted italic">
                <Lightbulb className="mt-0.5 size-3 shrink-0" />
                {note}
              </div>
            )}
            <Message role="user" onClick={click} current={current}>
              {t.input_text}
            </Message>
            <Message
              role="assistant"
              error={t.outcome !== 'ok'}
              onClick={click}
              current={current}
              footer={
                <>
                  {t.outcome !== 'ok' && <OutcomeBadge outcome={t.outcome} code={t.error_code} status={t.http_status} />}
                  <span className="tabular">{fmtMs(t.latency_ms)}</span>
                </>
              }
            >
              {t.outcome === 'ok' ? t.output_text || (calls.length ? '(no text, tool calls only)' : '(empty reply)') : t.error || '(no reply)'}
            </Message>
            {calls.length > 0 && (
              <div className="max-w-[88%] pl-2">
                <div className="mb-1 text-[11px] font-semibold tracking-wide text-muted uppercase">Tool Calls ({calls.length})</div>
                <ToolCallList calls={calls} compact />
              </div>
            )}
          </li>
        )
      })}
    </ol>
  )
}

/** For the result drawer: every turn of the result's conversation, this turn highlighted. Nothing for single-turn results. */
export function ConversationContext({ result, onOpen, canOpen }: { result: Result; onOpen?: (r: Result) => void; canOpen?: (r: Result) => boolean }) {
  const key = result.conversation_key
  const { data, isLoading } = useQuery({
    queryKey: keys.conversation(result.run_id, key),
    queryFn: key ? () => api.runs.results(result.run_id, { conversation_key: key }).then((r) => r.items) : skipToken,
    staleTime: 10_000,
  })
  if (!key) return null
  if (isLoading) return <Loading label="Loading the conversation…" />
  const turns = [...(data ?? [])].sort(byTurn)
  if (turns.length < 2) return null
  return (
    <section>
      <h3 className="mb-1.5 text-[11.5px] font-semibold tracking-wide text-muted uppercase">Conversation ({turns.length} Turns)</h3>
      <div className="max-h-[560px] overflow-y-auto rounded-md border border-line bg-surface-2 p-3">
        <Transcript turns={turns} currentId={result.id} onTurnClick={onOpen} canOpen={canOpen} />
      </div>
    </section>
  )
}
