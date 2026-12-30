import { useMemo, useState } from 'react'
import type { Result } from '../api/types'
import { ResultDrawer } from '../components/resultDrawer'
import { OutcomeBadge } from '../components/status'
import { Message } from '../components/transcript'
import { Badge, Button, Card } from '../components/ui'
import { display, fmtInt, fmtMs, groupBy, humanize, truncate } from '../lib/utils'
import { groupCases } from './batch'
import type { ModuleViewProps } from './common'

/** Scripts rendered at once (each card holds every repetition's transcript). */
const TRANSCRIPT_PAGE = 50

/**
 * Side-by-side transcripts per script and repetition. A chat session passes its own `title` and
 * `hideRepetition` (one conversation, not a scripted run).
 */
export function TranscriptsView({ run, results, title, hideRepetition = false }: ModuleViewProps & { title?: string; hideRepetition?: boolean }) {
  const cases = useMemo(() => groupCases(results), [results])
  const ordered = useMemo(() => cases.flatMap(([, rs]) => rs), [cases])
  const [open, setOpen] = useState<number | null>(null)
  // As in the pivot: results of a live run arriving in between must not change the result shown.
  const [drawerRows, setDrawerRows] = useState<Result[]>([])
  const show = (r: Result) => {
    setDrawerRows(ordered)
    setOpen(ordered.indexOf(r))
  }
  const [limit, setLimit] = useState(TRANSCRIPT_PAGE)
  if (!cases.length) return <p className="text-[13px] text-muted">No messages yet.</p>
  return (
    <div className="flex flex-col gap-4">
      {cases.slice(0, limit).map(([key, rs]) => {
        const convs = groupBy(rs, (r) => r.conversation_key ?? String(r.repetition))
        const first = rs[0]
        return (
          <Card
            key={key}
            title={title ?? `Script #${(first.prompt_index ?? 0) + 1}`}
            actions={Object.entries(first.variables ?? {}).map(([k, v]) => (
              <Badge key={k} tone="accent" className="font-mono">
                {k}={v}
              </Badge>
            ))}
            bodyClassName="p-0"
          >
            <div className="flex gap-px overflow-x-auto bg-line">
              {Array.from(convs.entries()).map(([ck, turns]) => (
                <div key={ck} className="flex min-w-[340px] flex-1 flex-col gap-2 bg-surface p-3">
                  <div className="text-[11px] font-semibold tracking-wide text-muted uppercase">
                    {!hideRepetition && `Repetition ${turns[0].repetition + 1}`}
                    {turns[0].extra?.conversation_id ? (
                      <span className="font-normal normal-case" title={display(turns[0].extra.conversation_id)}>
                        {hideRepetition ? 'Conversation ID ' : ' · Conversation ID '}
                        <span className="font-mono">{truncate(display(turns[0].extra.conversation_id), 18)}</span>
                      </span>
                    ) : null}
                  </div>
                  {turns
                    .sort((a, b) => a.turn_index - b.turn_index)
                    .map((t) => (
                      <div key={t.id} className="flex flex-col gap-1.5">
                        <Message focusable role="user" onClick={() => show(t)}>
                          {t.input_text}
                        </Message>
                        <Message
                          focusable
                          role="assistant"
                          error={t.outcome !== 'ok'}
                          onClick={() => show(t)}
                          footer={
                            <>
                              {t.outcome !== 'ok' && <OutcomeBadge outcome={t.outcome} code={t.error_code} status={t.http_status} />}
                              <span className="tabular">{fmtMs(t.latency_ms)}</span>
                              {Object.entries(t.meta ?? {})
                                .slice(0, 3)
                                .map(([k, v]) => (
                                  <span key={k}>
                                    {humanize(k)}: {display(v)}
                                  </span>
                                ))}
                            </>
                          }
                        >
                          {t.outcome === 'ok' ? t.output_text || '(empty reply)' : t.error || '(no reply)'}
                        </Message>
                      </div>
                    ))}
                </div>
              ))}
            </div>
          </Card>
        )
      })}
      {cases.length > limit && (
        <div className="flex items-center gap-2 text-xs text-muted">
          Showing {fmtInt(limit)} of {fmtInt(cases.length)} scripts.
          <Button size="xs" onClick={() => setLimit((n) => n + TRANSCRIPT_PAGE)}>
            Show More
          </Button>
        </div>
      )}
      <ResultDrawer runId={run.id} rows={drawerRows} index={open} onIndexChange={setOpen} />
    </div>
  )
}

export function ChatTranscript({ run, results }: ModuleViewProps) {
  // Memoized: a new array on every render would regroup the transcript each time.
  const turns = useMemo(() => results.map((r) => ({ ...r, case_key: 'chat', conversation_key: 'chat' })), [results])
  return <TranscriptsView run={run} results={turns} title="Chat Session" hideRepetition />
}
