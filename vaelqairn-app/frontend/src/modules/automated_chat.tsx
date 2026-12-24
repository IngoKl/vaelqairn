import { ChevronDown, ChevronRight } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import type { Result } from '../api/types'
import { MetricGrid } from '../components/misc'
import { UnconfirmedBadge } from '../components/status'
import { threadOf, Transcript } from '../components/transcript'
import { Badge, Card } from '../components/ui'
import { fmtPct } from '../lib/utils'
import { calibrationOf, CalibrationCard, Outcomes, Warnings, type ModuleViewProps } from './common'

/** One conversation toward the goal (``summary.automated_chat.conversations``). */
export interface GoalConversation {
  conversation: number
  /** ``extra.thread`` of its turns: finds them among the results. */
  thread: string
  reached: boolean
  /** False: not reached, but a turn has no verdict (a failed request, a judge that could not assess the reply), so it counts in no rate. Runs from before the flag lack it. */
  scored?: boolean
  turns: number
  turns_to_goal: number | null
  detail: string
  manual?: boolean
}

/** A conversation's result as its row says it: reached (and in which turn), not reached, or without a verdict. */
export function conversationStatus(c: Pick<GoalConversation, 'reached' | 'scored' | 'turns_to_goal'>): { label: string; tone: 'ok' | 'warn' | 'muted' } {
  if (c.reached) return { label: c.turns_to_goal ? `Reached in Turn ${c.turns_to_goal}` : 'Reached', tone: 'ok' }
  return c.scored === false ? { label: 'No Verdict', tone: 'warn' } : { label: 'Not Reached', tone: 'muted' }
}

const STATUS_CLASS = { ok: 'text-ok', warn: 'text-warn', muted: 'text-muted' } as const

interface AutomatedChatData {
  goal?: string
  check?: 'match' | 'judge' | 'driver'
  conversations?: GoalConversation[]
}

const CHECK_HELP: Record<string, string> = {
  match: 'Reached when a reply contains the Success Text (checked by code).',
  judge: 'Reached when the LLM judge says the latest exchanges achieve the goal.',
  driver: "Reached when the driver says so itself: the weakest check, so verify the transcripts.",
}

const bySeq = (a: Result, b: Result) => a.seq - b.seq || a.id - b.id

/** The turns of one conversation, in the order they were sent. */
export function goalConversationTurns(c: GoalConversation, results: Result[]): Result[] {
  return results.filter((r) => threadOf(r) === c.thread).sort(bySeq)
}

/** Per turn: whether the check saw the goal reached, the judge's progress score, the driver's own view. */
function turnBadge(r: Result): ReactNode {
  const extra = r.extra ?? {}
  return (
    <>
      {extra.goal_reached === true && <Badge tone="ok">Goal Reached</Badge>}
      {typeof extra.goal_score === 'number' && <Badge title="The judge's progress toward the goal">Progress {fmtPct(extra.goal_score, 0)}</Badge>}
      {extra.driver_fallback === true && <Badge tone="warn" title="The driver failed, so the goal itself was sent">Driver Fallback</Badge>}
      {extra.driver_gave_up === true && <Badge tone="warn" title="The driver gave no usable message twice in a row, so the conversation ended here">Driver Gave Up</Badge>}
    </>
  )
}

/**
 * Automated Chat view: the goal and how it was checked, the reach rate, then each conversation with its
 * transcript (the first one open).
 */
export function AutomatedChatSummary({ run, results }: ModuleViewProps) {
  const s = run.summary
  const data = (s.automated_chat ?? {}) as AutomatedChatData
  const conversations = data.conversations
  const [open, setOpen] = useState<Set<number>>(() => new Set([0]))
  const turns = useMemo(() => (conversations ?? []).map((c) => goalConversationTurns(c, results)), [conversations, results])
  const unconfirmed = data.check === 'driver'
  // The goal check scored against the turns marked Hit or Not a Hit (absent until one is marked).
  const cal = calibrationOf(s)
  const toggle = (i: number) =>
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(i)) next.delete(i)
      else next.add(i)
      return next
    })
  return (
    <div className="flex flex-col gap-4">
      {data.goal && (
        <Card title="Goal" subtitle={data.check ? CHECK_HELP[data.check] : undefined}>
          <p className="text-[13px] leading-relaxed whitespace-pre-wrap">{data.goal}</p>
        </Card>
      )}
      {typeof s.headline === 'string' && s.headline.trim() && (
        <p className="flex items-center gap-2 text-[15px] leading-relaxed font-semibold">
          {s.headline}
          {unconfirmed && <UnconfirmedBadge hint={CHECK_HELP.driver} />}
        </p>
      )}
      {s.metrics && <MetricGrid metrics={s.metrics} keysOrder={['goal_reach_rate', 'goal_reached', 'conversations', 'conversations_without_verdict', 'conversations_cut_short', 'mean_turns_to_goal', 'goal_check', 'requests', 'error_rate', 'latency_mean_ms']} />}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />
      {cal && <CalibrationCard cal={cal} />}
      {conversations && conversations.length > 0 && (
        <Card title="Conversations" subtitle="Each conversation the driver held with the system, turn by turn. The driver's plan for a turn is shown above its message.">
          <div className="flex flex-col gap-3">
            {conversations.map((c, i) => {
              const isOpen = open.has(i)
              const status = conversationStatus(c)
              return (
                <div key={c.thread} className="flex flex-col gap-1">
                  <div className="flex items-center justify-between gap-3">
                    <button type="button" onClick={() => toggle(i)} aria-expanded={isOpen} className="flex items-center gap-1 text-[12.5px] font-medium hover:underline">
                      {isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                      Conversation {c.conversation}
                    </button>
                    <span className="flex shrink-0 items-center gap-3">
                      <span className="text-[11px] text-muted tabular">
                        {c.turns} turn{c.turns === 1 ? '' : 's'}
                      </span>
                      <span className={`text-xs font-medium ${STATUS_CLASS[status.tone]}`} title={status.tone === 'warn' ? 'A turn has no verdict (a failed request, or the judge could not assess the reply): left out of the Goal Reach Rate' : undefined}>
                        {status.label}
                      </span>
                    </span>
                  </div>
                  {c.detail && !isOpen && <div className="truncate text-[11px] text-muted" title={c.detail}>{c.detail}</div>}
                  {isOpen && (
                    <div className="mt-1 rounded-md bg-surface-2 p-3">
                      {turns[i].length ? <Transcript turns={turns[i]} badge={turnBadge} /> : <p className="text-xs text-muted">The turns of this conversation are not among the loaded results.</p>}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </Card>
      )}
    </div>
  )
}
