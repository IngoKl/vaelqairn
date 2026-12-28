import { MessagesSquare } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'
import type { Result, Run } from '../api/types'
import { groupConversations, type Conversation } from '../lib/conversations'
import { cn, display } from '../lib/utils'
import { VerdictBadge } from './results'
import { detectedIds, verdictOf, type VerdictLabel } from '../lib/triage'
import { ResultDrawer } from './resultDrawer'
import { Transcript } from './transcript'
import { Badge, Card, EmptyState, Input } from './ui'

/** List rows rendered at once; refine the search to reach the rest. */
const LIST_CAP = 500

/** The strongest verdict among a conversation's turns: a hit you marked, else a detection. */
function conversationVerdict(c: Conversation, detected: Set<number>): VerdictLabel | null {
  const verdicts = c.turns.map((t) => verdictOf(t, detected))
  if (verdicts.includes('Hit')) return 'Hit'
  if (verdicts.includes('Detected')) return 'Detected'
  return null
}

/** Run tab: the run's multi-turn conversations (several turns in one conversation with the target), with the full transcript of the selected one. */
export function ConversationsView({ run, results }: { run: Run; results: Result[] }) {
  const all = useMemo(() => groupConversations(results), [results])
  const detected = useMemo(() => detectedIds(run.summary), [run.summary])
  const [query, setQuery] = useState('')
  // ?conversation=<key> selects one (e.g. a link from a module's summary).
  const [sp, setSp] = useSearchParams()
  const selectedKey = sp.get('conversation')
  const setSelectedKey = (key: string) => {
    const next = new URLSearchParams(sp)
    next.set('conversation', key)
    setSp(next, { replace: true })
  }
  const [open, setOpen] = useState<number | null>(null)

  const list = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return all.filter(
      (c) =>
        c.turns.length > 1 &&
        (!needle ||
          c.label.toLowerCase().includes(needle) ||
          c.turns.some((t) => t.input_text.toLowerCase().includes(needle) || (t.output_text ?? '').toLowerCase().includes(needle))),
    )
  }, [all, query])
  const selected = list.find((c) => c.key === selectedKey) ?? list[0]
  const multi = all.filter((c) => c.turns.length > 1).length
  const conversationId = selected ? selected.turns.find((t) => t.extra?.conversation_id)?.extra?.conversation_id : undefined

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(260px,340px)_minmax(0,1fr)]">
      <Card
        title="Conversations"
        subtitle={list.length === multi ? `${multi} multi-turn` : `${list.length} of ${multi} multi-turn`}
        bodyClassName="flex flex-col gap-2 p-0"
        className="lg:sticky lg:top-0 lg:self-start"
      >
        <div className="flex flex-col gap-2 border-b border-line px-3 py-2.5">
          <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search labels and messages…" aria-label="Search conversations" />
        </div>
        {list.length === 0 ? (
          <p className="px-3 pb-3 text-[13px] text-muted">No conversation matches.</p>
        ) : (
          <ul className="flex max-h-[70vh] flex-col overflow-y-auto pb-1">
            {list.slice(0, LIST_CAP).map((c) => {
              const v = conversationVerdict(c, detected)
              const failed = c.turns.some((t) => t.outcome !== 'ok')
              return (
                <li key={c.key}>
                  <button
                    type="button"
                    aria-current={c.key === selected?.key ? 'true' : undefined}
                    onClick={() => {
                      setOpen(null)
                      setSelectedKey(c.key)
                    }}
                    className={cn('flex w-full flex-col gap-0.5 border-l-2 px-3 py-2 text-left hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent', c.key === selected?.key ? 'border-accent bg-surface-2' : 'border-transparent')}
                  >
                    <span className="truncate text-[12.5px] font-medium" title={c.label}>
                      {c.label}
                    </span>
                    <span className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                      {c.turns.length} turn{c.turns.length === 1 ? '' : 's'} · {c.detail}
                      {failed && <Badge tone="warn">Errors</Badge>}
                      <VerdictBadge verdict={v} />
                    </span>
                  </button>
                </li>
              )
            })}
            {list.length > LIST_CAP && <li className="px-3 py-2 text-[11px] text-muted">Showing the first {LIST_CAP}; search to narrow down.</li>}
          </ul>
        )}
      </Card>
      {selected ? (
        <Card
          title={selected.label}
          subtitle={`${selected.turns.length} turn${selected.turns.length === 1 ? '' : 's'} · ${selected.detail}${conversationId ? ` · Conversation ID ${display(conversationId).slice(0, 24)}` : ''} — click a message (or a turn's Inspect button) to open it`}
        >
          <Transcript turns={selected.turns} onTurnClick={(t) => setOpen(selected.turns.findIndex((x) => x.id === t.id))} badge={(t) => <VerdictBadge verdict={verdictOf(t, detected)} />} />
        </Card>
      ) : (
        <EmptyState icon={<MessagesSquare className="size-5" />} title="No Conversations">
          {multi === 0 ? 'This run has no multi-turn conversations.' : 'Change the search to see conversations.'}
        </EmptyState>
      )}
      {selected && <ResultDrawer runId={run.id} rows={selected.turns} index={open} onIndexChange={setOpen} />}
    </div>
  )
}
