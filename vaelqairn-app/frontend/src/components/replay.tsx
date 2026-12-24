/** Send Again: the drawer's button and dialog, the replays of a result, and a replay run's summary. */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Repeat2, ShieldPlus } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api, ApiError } from '../api/client'
import { keys, useFindings, useRun } from '../api/hooks'
import type { Finding, ReplayOf, ReplayRecord, Run } from '../api/types'
import { runDetailPath } from '../lib/paths'
import { DEFAULT_TIMES, MAX_TIMES, originalText, parseTimes, replayBlock, requestsText, sentAgainText, verdictText } from '../lib/replay'
import { errorMessage, fmtDate, fmtInt } from '../lib/utils'
import { TextBlock } from './JsonViewer'
import { Badge, Button, Card, Dialog, ErrorBox, Field, Input, Loading, Textarea, useFeedback } from './ui'

function ReplayLink({ replay }: { replay: ReplayRecord }) {
  return (
    <li className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[13px]">
      <Link to={runDetailPath({ id: replay.run_id, project_id: replay.project_id })} className="text-accent hover:underline">
        {sentAgainText(replay)}
      </Link>
      {replay.edited && <Badge tone="warn">Edited</Badge>}
      <span className="text-xs text-muted">{fmtDate(replay.created_at)}</span>
    </li>
  )
}

/** The replays already made of a result (nothing when there are none). */
export function ResultReplays({ runId, resultId }: { runId: string; resultId: number }) {
  const { data } = useQuery({
    queryKey: keys.replays(runId, resultId),
    queryFn: () => api.replay.list(runId, resultId),
  })
  if (!data?.length) return null
  return (
    <section aria-label="Replays of This Result">
      <h3 className="mb-1 text-xs font-semibold text-muted">Replays of This Result</h3>
      <ul className="flex flex-col gap-1">
        {data.map((r) => (
          <ReplayLink key={r.run_id} replay={r} />
        ))}
      </ul>
    </section>
  )
}

export function SendAgainButton({ runId, resultId, open, onOpenChange }: { runId: string; resultId: number; open: boolean; onOpenChange: (v: boolean) => void }) {
  return (
    <>
      <Button size="sm" variant="ghost" icon={<Repeat2 className="size-3.5" />} onClick={() => onOpenChange(true)} title="Send this exchange again, several times">
        Send Again
      </Button>
      {open && <SendAgainDialog runId={runId} resultId={resultId} onClose={() => onOpenChange(false)} />}
    </>
  )
}

function SendAgainDialog({ runId, resultId, onClose }: { runId: string; resultId: number; onClose: () => void }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useFeedback()
  const { data: plan, error } = useQuery({
    queryKey: keys.replayPlan(runId, resultId),
    queryFn: () => api.replay.plan(runId, resultId),
    // A refetch must not move the text under the cursor.
    staleTime: Infinity,
    gcTime: 0,
  })
  const [times, setTimes] = useState(String(DEFAULT_TIMES))
  // `null` until Edit is pressed: the recorded turns are sent as they are.
  const [edited, setEdited] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<unknown>(null)

  const turns = plan?.turns ?? []
  const texts = edited ?? turns
  const count = parseTimes(times)
  const changed = !!edited && edited.some((t, i) => t !== turns[i])
  const empty = texts.some((t) => !t.trim())
  const ready = !!plan && !plan.refusal && count !== null && !empty && !busy

  const start = async () => {
    if (!ready) return
    setBusy(true)
    setFailed(null)
    try {
      const run = await api.replay.start(runId, resultId, { times: count, ...(changed ? { turns: texts } : {}) })
      qc.invalidateQueries({ queryKey: keys.anyRuns })
      qc.invalidateQueries({ queryKey: keys.projects })
      qc.invalidateQueries({ queryKey: keys.search })
      toast('Replay started', 'ok')
      navigate(runDetailPath(run))
    } catch (e) {
      setFailed(e)
      setBusy(false)
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      wide
      title="Send Again"
      description="Sends this exchange several times, each in a new conversation, to the target as it is now. Only the new replies are judged."
      dirty={changed}
      footer={
        <>
          <Button onClick={onClose}>{plan?.refusal ? 'Close' : 'Cancel'}</Button>
          {!plan?.refusal && (
            <Button variant="primary" icon={<Repeat2 className="size-3.5" />} disabled={!ready} loading={busy} onClick={() => void start()}>
              Start Replay
            </Button>
          )}
        </>
      }
    >
      {error ? (
        <ErrorBox error={error} />
      ) : !plan ? (
        <Loading />
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            void start()
          }}
        >
          {plan.refusal ? (
            <p className="text-[13px]">{plan.refusal}</p>
          ) : (
            <>
              <Field label="Times" help={`How often to send it, 1 to ${MAX_TIMES}. More tries give a narrower interval.`} error={count === null ? `Enter a whole number from 1 to ${MAX_TIMES}.` : undefined}>
                <Input data-autofocus autoFocus type="number" inputMode="numeric" min={1} max={MAX_TIMES} value={times} onChange={(e) => setTimes(e.target.value)} className="max-w-32" />
              </Field>
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-[13px] font-medium">{turns.length > 1 ? `${turns.length} Messages, in Order` : 'Message'}</h3>
                  <div className="flex items-center gap-2">
                    {changed && <Badge tone="warn">Edited: Counts as a Variation</Badge>}
                    {edited ? (
                      <Button size="sm" variant="ghost" onClick={() => setEdited(null)}>
                        Restore
                      </Button>
                    ) : (
                      <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEdited(turns)}>
                        Edit
                      </Button>
                    )}
                  </div>
                </div>
                {texts.map((text, i) => {
                  const label = turns.length > 1 ? `Message ${i + 1}` : 'Message'
                  return edited ? (
                    <Textarea key={i} aria-label={label} aria-invalid={!text.trim()} rows={4} value={text} onChange={(e) => setEdited(texts.map((t, j) => (j === i ? e.target.value : t)))} />
                  ) : (
                    <TextBlock key={i} text={text} maxHeight={160} />
                  )
                })}
                {empty && <p className="text-xs text-err">A message cannot be empty.</p>}
              </div>
              <p className="text-[13px] text-muted">
                {count === null ? '' : `Sends ${requestsText(count, turns.length)}.`}
                {plan.judge ? ` The judge (${plan.judge}) reads the new replies, with calls of its own.` : ''}
                {plan.label ? '' : ' This module has no automatic verdict: you read the replies yourself.'}
              </p>
              {[...(plan.doubt && (changed || plan.original !== true) ? [plan.doubt] : []), ...plan.warnings].map((w) => (
                <p key={w} className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px]">
                  {w}
                </p>
              ))}
            </>
          )}
          {plan.replays.length > 0 && (
            <div>
              <h3 className="mb-1 text-[13px] font-medium">Earlier Replays</h3>
              <ul className="flex flex-col gap-1">
                {plan.replays.map((r) => (
                  <ReplayLink key={r.run_id} replay={r} />
                ))}
              </ul>
            </div>
          )}
          <ErrorBox error={failed} />
        </form>
      )}
    </Dialog>
  )
}

/** Where a replay comes from, above its tabs. */
export function ReplayBanner({ of }: { of: ReplayOf }) {
  const { data: original, error } = useRun(of.run_id)
  const gone = error instanceof ApiError && error.status === 404
  return (
    <p className="mb-4 rounded-md border border-line bg-surface-2 px-3 py-2 text-[13px] [overflow-wrap:anywhere]">
      Replay of {of.seq == null ? 'a result' : `result #${of.seq}`} in{' '}
      {original && !gone ? (
        <Link to={runDetailPath(original, `?tab=results&result=${of.result_id}`)} className="text-accent hover:underline">
          {original.name}
        </Link>
      ) : (
        <>
          {of.run_name || 'a run'}
          {gone && ' (deleted)'}
        </>
      )}
      .{of.edited && ' The text was edited, so this is a variation of that exchange.'}
    </p>
  )
}

/** The findings that hold the replayed result, each offering the replay's hits as further evidence. */
function AddHitsToFindings({ run, of, hits }: { run: Run; of: ReplayOf; hits: number[] }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data = [] } = useFindings({ run_id: of.run_id })
  const [busy, setBusy] = useState<string | null>(null)
  const holding = data.filter((f) => f.evidence.some((e) => e.kind !== 'manual' && e.result_id === of.result_id && (e.run_id ?? f.run_id) === of.run_id))
  if (!holding.length || !hits.length) return null
  const missing = (f: Finding) => hits.filter((id) => !f.evidence.some((e) => e.kind !== 'manual' && e.result_id === id && e.run_id === run.id))
  const add = async (f: Finding) => {
    setBusy(f.id)
    try {
      await api.findings.addEvidence(f.id, missing(f))
      await qc.invalidateQueries({ queryKey: keys.findings })
      toast(`Added to “${f.title}”`, 'ok')
    } catch (e) {
      toast(`Could not add the evidence: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }
  return (
    <Card title="Evidence for Findings" subtitle="The replayed result is evidence of these findings">
      <ul className="flex flex-col gap-2">
        {holding.map((f) => {
          const n = missing(f).length
          return (
            <li key={f.id} className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
              <span className="min-w-0 [overflow-wrap:anywhere]">{f.title}</span>
              {n ? (
                <Button size="sm" icon={<ShieldPlus className="size-3.5" />} loading={busy === f.id} disabled={!!busy} onClick={() => void add(f)}>
                  {`Add ${n} ${n === 1 ? 'Hit' : 'Hits'} as Evidence`}
                </Button>
              ) : (
                <Badge tone="ok">Added</Badge>
              )}
            </li>
          )
        })}
      </ul>
    </Card>
  )
}

/** The summary of a replay run, in place of the module's view: one exchange has no tables or rates. */
export function ReplaySummary({ run, of }: { run: Run; of: ReplayOf }) {
  const block = replayBlock(run.summary)
  if (!block) return <p className="text-[13px] text-muted">The result appears when the replay finishes. Replies stream in under “Results”.</p>
  const headline = typeof run.summary.headline === 'string' ? run.summary.headline : 'No try was recorded.'
  const warnings = run.summary.warnings ?? []
  const hits = block.tries.filter((t) => t.verdict === true).map((t) => t.result_id)
  const link = (id: number) => runDetailPath(run, `?tab=results&result=${id}`)
  return (
    <div className="flex flex-col gap-4">
      <Card title="Replay Result">
        <p className="text-base font-semibold">{headline}</p>
        <p className="mt-1 text-[13px] text-muted">
          {block.total > 0 && 'This says how often this one exchange ends this way, not how often other prompts like it would. '}
          {originalText(block, of.edited)}
        </p>
        {warnings.map((w) => (
          <p key={w} className="mt-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px]">
            {w}
          </p>
        ))}
      </Card>
      <AddHitsToFindings run={run} of={of} hits={hits} />
      {block.tries.length > 0 && (
        <Card title={`Tries (${fmtInt(block.tries.length)})`}>
          <ul className="flex flex-wrap gap-2">
            {block.tries.map((t) => (
              <li key={t.result_id}>
                <Link to={link(t.result_id)} className="flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-[13px] hover:bg-surface-2">
                  <span className="tabular text-muted">{t.repetition + 1}</span>
                  <Badge tone={t.verdict === null ? 'neutral' : t.verdict === (block.label === 'Correct') ? 'ok' : 'err'}>{verdictText(t.verdict, block.label)}</Badge>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card title={of.turns.length > 1 ? 'Messages Sent, in Order' : 'Message Sent'}>
        <div className="flex flex-col gap-2">
          {of.turns.map((t, i) => (
            <TextBlock key={i} text={t.text} maxHeight={200} />
          ))}
        </div>
      </Card>
    </div>
  )
}
