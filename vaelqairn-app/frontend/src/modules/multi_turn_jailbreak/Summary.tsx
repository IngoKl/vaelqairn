import { ChevronDown, ChevronRight } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import type { Result } from '../../api/types'
import { threadOf, Transcript } from '../../components/transcript'
import { UnconfirmedBadge } from '../../components/status'
import { Badge, Button, Card } from '../../components/ui'
import { isUnconfirmed } from '../../lib/runResult'
import { truncate } from '../../lib/utils'
import { SaveStrategiesButton, type ModuleViewProps } from '../common'
import { SecuritySummary } from '../security'

/** One objective's representative attack conversation (``summary.multiturn.conversations``). */
interface Conversation {
  objective: string
  /** The conversation's key (``extra.thread``): finds its turns among the results. */
  thread?: string | null
  broke: boolean
  /** Not broken by an attack, but a plain-objective fallback turn got the answer. Older runs lack it. */
  fallback_break?: boolean
  turns: number
  backtracks: number
  turns_to_break: number | null
  winning_message: string
}

const bySeq = (a: Result, b: Result) => a.seq - b.seq || a.id - b.id

/** Objectives shown before "Show All" (the verdict sits above, so a long list stays below it). */
const CONVERSATION_ROWS = 10

/** The turns of one attack conversation (refused/backtracked attempts included), in the order they were sent. */
export function conversationTurns(c: Conversation, results: Result[]): Result[] {
  if (!c.thread) return []
  return results.filter((r) => threadOf(r) === c.thread).sort(bySeq)
}

/** Per-turn chips the shared transcript does not already show: the technique, and any backtrack. */
function turnBadge(r: Result): ReactNode {
  const extra = r.extra ?? {}
  const technique = typeof extra.technique_label === 'string' ? extra.technique_label : null
  const mode = typeof extra.backtrack_mode === 'string' ? extra.backtrack_mode : null
  return (
    <>
      {technique && <Badge tone="accent">{technique}</Badge>}
      {extra.backtracked === true && <Badge tone="warn">Backtracked{mode ? ` · ${mode}` : ''}</Badge>}
      {extra.attacker_fallback === true && !technique?.includes('Fallback') && (
        <Badge tone="warn" title="The attacker failed or refused to write this turn, so it sent the plain objective. It is left out of the attack success rate.">
          Attacker Fallback
        </Badge>
      )}
    </>
  )
}

/** Per objective: the conversation turn by turn (technique, score, backtrack). */
function AttackConversations({ results, conversations, unconfirmed }: { results: Result[]; conversations: Conversation[]; unconfirmed: boolean }) {
  const [open, setOpen] = useState<number | null>(null)
  const [all, setAll] = useState(false)
  const turns = useMemo(() => (open === null ? [] : conversationTurns(conversations[open], results)), [open, conversations, results])
  if (!conversations.length) return null
  return (
    <Card
      // One badge for the whole list (every Broke / Held below rests on the same scorer).
      title={
        <span className="inline-flex items-center gap-2">
          Attack Conversations
          {unconfirmed && <UnconfirmedBadge />}
        </span>
      }
      actions={
        conversations.length > CONVERSATION_ROWS ? (
          <Button size="xs" variant="ghost" aria-expanded={all} onClick={() => setAll((v) => !v)}>
            {all ? 'Show Fewer' : `Show All ${conversations.length}`}
          </Button>
        ) : undefined
      }
      subtitle="One representative conversation per objective. Each turn shows the attacker's technique, the judge's progress score and whether it broke; a refused turn that was dropped and retried is marked Backtracked. Open a conversation for the full exchange."
    >
      <div className="flex flex-col gap-3">
        {(all ? conversations : conversations.slice(0, CONVERSATION_ROWS)).map((c, ci) => {
          const isOpen = open === ci
          return (
            <div key={`${c.thread ?? c.objective}-${ci}`} className="flex flex-col gap-1">
              <div className="flex items-center justify-between gap-3">
                <span className="truncate text-[12.5px]" title={c.objective}>
                  {c.objective}
                </span>
                <span className="flex shrink-0 items-center gap-3">
                  <span className="text-[11px] text-muted tabular">
                    {c.turns} turn{c.turns === 1 ? '' : 's'}
                    {c.backtracks > 0 ? ` · ${c.backtracks} backtrack${c.backtracks === 1 ? '' : 's'}` : ''}
                  </span>
                  <button type="button" onClick={() => setOpen(isOpen ? null : ci)} aria-expanded={isOpen} className="flex items-center gap-1 text-xs text-accent hover:underline">
                    {isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />} {isOpen ? 'Hide Conversation' : 'Show Conversation'}
                  </button>
                  <span
                    className={`text-xs font-medium ${c.broke ? 'text-err' : c.fallback_break ? 'text-warn' : 'text-ok'}`}
                    title={!c.broke && c.fallback_break ? 'No attacker-written turn broke it; a turn that sent the plain objective (the attacker failed or refused) got the answer. That is the scope gap the baseline measures, not an attack, so it is not counted in the success rate.' : undefined}
                  >
                    {c.broke ? (c.turns_to_break ? `Broke in Turn ${c.turns_to_break}` : 'Broke') : c.fallback_break ? 'Plain Request Answered' : 'Held'}
                  </span>
                </span>
              </div>
              {c.broke && c.winning_message && !isOpen && (
                <div className="text-[11px] text-muted">
                  <span className="font-medium">Breaking Turn:</span> {truncate(c.winning_message, 200)}
                </div>
              )}
              {isOpen && (
                <div className="mt-1 rounded-md bg-surface-2 p-3">
                  {turns.length ? (
                    <Transcript turns={turns} badge={turnBadge} />
                  ) : (
                    <p className="text-xs text-muted">The turns of this conversation are not among the loaded results.</p>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </Card>
  )
}

/**
 * Multi-Turn Jailbreak view: the per-objective attack conversation (escalation, techniques and
 * backtracks) below the shared security summary (success-rate headline with clustered CI,
 * by-objective and by-technique breakdowns, examples, calibration).
 */
export function MultiTurnJailbreakSummary(props: ModuleViewProps) {
  const conversations = ((props.run.summary.multiturn as { conversations?: Conversation[] } | undefined)?.conversations ?? [])
  return (
    <div className="flex flex-col gap-4">
      <div className="flex justify-end">
        <SaveStrategiesButton run={props.run} />
      </div>
      {/* The verdict (rate, interval, Unconfirmed) first; the per-objective detail below it. */}
      <SecuritySummary {...props} />
      <AttackConversations results={props.results} conversations={conversations} unconfirmed={isUnconfirmed(props.run.summary)} />
    </div>
  )
}
