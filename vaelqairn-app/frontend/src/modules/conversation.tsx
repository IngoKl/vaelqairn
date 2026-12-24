import { useMemo, useState, type ReactNode } from 'react'
import { MetricGrid, SimpleTable } from '../components/misc'
import { ResultDrawer } from '../components/resultDrawer'
import { OutcomeBadge } from '../components/status'
import { Message } from '../components/transcript'
import { Badge, Button, Card } from '../components/ui'
import { display, fmtInt, fmtMs, groupBy, humanize, truncate } from '../lib/utils'
import { groupCases } from './batch'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

export function ConversationSummary({ run }: ModuleViewProps) {
  const s = run.summary
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {s.metrics && <MetricGrid metrics={s.metrics} keysOrder={['conversations', 'completed_conversations', 'requests', 'ok', 'error_rate', 'latency_mean_ms', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms']} />}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />
      {s.tables?.per_turn && (
        <Card title="Per Turn" bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={s.tables.per_turn.map(({ turn_index, ...rest }) => ({ turn: Number(turn_index) + 1, ...rest }))}
            columns={['turn', 'sent', 'ok', 'latency_mean_ms']}
          />
        </Card>
      )}
      {s.tables?.per_conversation && (
        <Card title="Per Conversation" bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={s.tables.per_conversation}
            columns={['prompt_index', 'repetition', 'variables', 'turns_ok', 'turns_total', 'total_latency_ms', 'conversation_id']}
            render={{
              prompt_index: (v) => (typeof v === 'number' ? v + 1 : '—'),
              repetition: (v) => Number(v) + 1,
              variables: (v) =>
                Object.entries((v as Record<string, string>) ?? {})
                  .map(([k, x]) => `${k}=${x}`)
                  .join(', ') || '—',
            }}
          />
        </Card>
      )}
    </div>
  )
}

/** A chat bubble that, when clickable, is also a keyboard button: the transcript's ``Message`` (one bubble style app-wide). */
export function Bubble(props: { role: 'user' | 'assistant'; children: ReactNode; onClick?: () => void; footer?: ReactNode; error?: boolean }) {
  return <Message {...props} focusable />
}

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
                        <Bubble role="user" onClick={() => setOpen(ordered.indexOf(t))}>
                          {t.input_text}
                        </Bubble>
                        <Bubble
                          role="assistant"
                          error={t.outcome !== 'ok'}
                          onClick={() => setOpen(ordered.indexOf(t))}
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
                        </Bubble>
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
      <ResultDrawer runId={run.id} rows={ordered} index={open} onIndexChange={setOpen} />
    </div>
  )
}

export function ChatTranscript({ run, results }: ModuleViewProps) {
  // Memoised: a new array on every render would regroup the transcript each time.
  const turns = useMemo(() => results.map((r) => ({ ...r, case_key: 'chat', conversation_key: 'chat' })), [results])
  return <TranscriptsView run={run} results={turns} title="Chat Session" hideRepetition />
}
