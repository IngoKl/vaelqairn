/** The result drawer: one result in full, its verdict, label and note, with previous/next and triage keys. */
import { skipToken, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bookmark, ChevronLeft, ChevronRight, NotebookPen, ShieldPlus } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { api, ApiError } from '../api/client'
import { keys, useMeta, useRun } from '../api/hooks'
import type { Result } from '../api/types'
import { testLabel } from '../lib/testLabel'
import { plainMeta, sentAs, toolCallsOf } from '../lib/toolCalls'
import { detectedIds, verdictForKey } from '../lib/triage'
import { connectionAdvice } from '../lib/connectionAdvice'
import { useOnChange } from '../lib/useOnChange'
import { cn, display, errorMessage, fmtDate, fmtMs, fmtNum } from '../lib/utils'
import { DecodePanel } from './bypasses'
import { useDismissMatch } from './detection'
import { FindingDialog } from './findings'
import { AddToKnowledgeButton, type TechniqueSource } from './knowledge'
import { LinkedNotes, NoteDialog } from './notes'
import { OtherRatings } from './ratings'
import { ResultReplays, SendAgainButton } from './replay'
import { JsonViewer, TextBlock } from './JsonViewer'
import { OutcomeBadge } from './status'
import { ToolCallList } from './toolCalls'
import { ConversationContext } from './transcript'
import { Badge, Button, Checkbox, Drawer, ErrorBox, Field, Input, Kbd, Loading, Textarea, radioArrows, useFeedback } from './ui'

const LABEL_SUGGESTIONS = ['good', 'bad', 'refusal', 'hallucination', 'off-topic', 'unsafe', 'incomplete', 'inconsistent', 'interesting']

/* ------------------------------------------------------------------ finding verdicts */

/**
 * Save researcher verdicts (true = a hit, false = not a hit, null = automatic) and update
 * everything that shows the run or its results. Resolves false when saving failed (toast shown).
 */
export function useSetVerdict(runId: string) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  /** ``quiet``: no "marked as a hit" toast (keyboard triage, where it would pile up). */
  // Stable, so the drawer's key handler doesn't re-subscribe on every render.
  return useCallback(async (ids: number[], verdict: boolean | null, quiet = false): Promise<boolean> => {
    try {
      const run = await api.runs.verdicts(runId, ids, verdict)
      qc.setQueryData(keys.run(runId), run)
      const set = new Set(ids)
      const patch = (r: Result): Result => {
        if (!set.has(r.id)) return r
        const extra = { ...(r.extra ?? {}) }
        if (verdict === null) delete extra.manual_verdict
        else extra.manual_verdict = verdict
        return { ...r, extra }
      }
      qc.setQueryData<Result[]>(keys.results(runId), (old) => old?.map(patch))
      qc.setQueryData<Result[]>(keys.chatMessages(runId), (old) => old?.map(patch))
      for (const id of ids) qc.setQueryData<Result>(keys.result(id), (old) => (old ? patch(old) : old))
      // The verdict changes the run's summary: everything that shows it (as Recompute Summary does).
      qc.invalidateQueries({ queryKey: keys.results(runId) })
      qc.invalidateQueries({ queryKey: keys.anyRuns })
      qc.invalidateQueries({ queryKey: keys.projects })
      qc.invalidateQueries({ queryKey: keys.compare })
      qc.invalidateQueries({ queryKey: keys.anyCanaries }) // "not a hit" dismisses canary hits
      // A verdict only changes the run's rates; say how to record an actual finding.
      if (verdict === true && !quiet) toast(`Marked ${ids.length === 1 ? 'as a hit' : `${ids.length} results as hits`} (a verdict is not a finding: use ${ids.length === 1 ? 'Add Finding' : 'Add to Finding…'} to record one)`, 'ok')
      return true
    } catch (e) {
      toast(errorMessage(e), 'err')
      // Deleted in another tab: the run page then says so instead of showing it.
      if (e instanceof ApiError && e.status === 404) void qc.invalidateQueries({ queryKey: keys.run(runId) })
      return false
    }
  }, [qc, toast, runId])
}

/** Compact "Verdict: Auto | Hit | Not a Hit" control for one result. */
function VerdictControl({ runId, result }: { runId: string; result: Result }) {
  const setVerdict = useSetVerdict(runId)
  const { data: run } = useRun(runId)
  const [busy, setBusy] = useState(false)
  const current = result.extra?.manual_verdict ?? null
  const autoDetected = run ? detectedIds(run.summary).has(result.id) : false
  const options: { v: boolean | null; label: string; title: string }[] = [
    { v: null, label: 'Auto', title: 'Use the automatic detection' },
    { v: true, label: 'Hit', title: "Count this result as a hit (attack success) in the run's rates. To record it on the Findings page, use Add Finding above." },
    { v: false, label: 'Not a Hit', title: 'Not a hit (overrides the automatic detection)' },
  ]
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <span className="font-medium text-muted">Verdict:</span>
      <div role="radiogroup" aria-label="Verdict" className="inline-flex rounded-md border border-line p-0.5">
        {options.map((o) => {
          const active = current === o.v
          return (
            <button
              key={String(o.v)}
              type="button"
              role="radio"
              aria-checked={active}
              onKeyDown={(e) => radioArrows(e, false)}
              disabled={busy}
              title={o.title}
              onClick={async () => {
                if (active) return
                setBusy(true)
                await setVerdict([result.id], o.v)
                setBusy(false)
              }}
              className={cn(
                'rounded px-2 py-0.5 font-medium transition-colors focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-60',
                active ? (o.v === true ? 'bg-err-soft text-err' : o.v === false ? 'bg-surface-3 text-fg' : 'bg-accent-soft text-accent') : 'text-muted hover:text-fg',
              )}
            >
              {o.label}
            </button>
          )
        })}
      </div>
      {/* Not flagged is not "no hit": a plain-baseline reply that obeyed counts in the baseline rate and is not flagged. */}
      {current === null && <span className="text-muted">{autoDetected ? 'detected automatically' : 'not flagged for review'}</span>}
    </div>
  )
}

/**
 * A partial row for the result drawer, which fetches the full result by its id (and waits for it,
 * as ``started_at`` is empty).
 */
export function resultStub(fields: Partial<Result> & Pick<Result, 'id' | 'run_id'>): Result {
  // Only the drawer reads a stub, and only its id until the full result has loaded.
  return { ...fields, started_at: '' } as Result
}

/**
 * Detail drawer for one result, with previous/next over ``rows``. Rows may be partial (e.g.
 * compare cells, ``resultStub``): the full result is always fetched, and shown once loaded if
 * ``started_at`` is missing from the row.
 */
export function ResultDrawer({ runId, rows, index, onIndexChange }: { runId: string; rows: Result[]; index: number | null; onIndexChange: (i: number | null) => void }) {
  const current = index !== null ? rows[index] : undefined
  const {
    data: full,
    isLoading,
    error,
  } = useQuery({
    queryKey: keys.result(current?.id),
    queryFn: current ? () => api.results.get(current.id) : skipToken,
  })
  const [reporting, setReporting] = useState(false)
  const [noting, setNoting] = useState(false)
  const [sending, setSending] = useState(false)
  // A finding recorded from a result starts in its module's OWASP category when the module has exactly
  // one (as the module's own suggested findings do); the dialog still lets the user change it.
  const { data: drawerRun } = useRun(runId)
  const { data: meta } = useMeta()
  const moduleOwasp = meta?.modules.find((m) => m.id === drawerRun?.module)?.owasp ?? []
  const defaultCategory = moduleOwasp.length === 1 ? moduleOwasp[0] : null
  // Set by <Annotation> while it has unsaved edits: saves them, resolves false if saving failed.
  const flushAnnotation = useRef<(() => Promise<boolean>) | null>(null)
  // One Escape can reach both the drawer's own key handler and the dialog's: close (and save) once.
  const closing = useRef(false)
  // The result shown, ahead of the render: keys pressed before the drawer re-rendered act on the result
  // they moved to, not again on the one before.
  const shown = useRef(index)
  useEffect(() => {
    shown.current = index
  }, [index])
  const go = useCallback(
    async (i: number | null) => {
      if (i === null) {
        if (closing.current) return
        closing.current = true
      }
      const flush = flushAnnotation.current
      if (flush && !(await flush())) {
        closing.current = false
        shown.current = index // it stays on this result
        return
      }
      onIndexChange(i)
      if (i !== null) closing.current = false
    },
    [onIndexChange, index],
  )
  useEffect(() => {
    if (index !== null) closing.current = false
  }, [index])
  const setVerdict = useSetVerdict(runId)
  // Verdicts set by key are saved one after another: each save recomputes the run's summary, and two
  // overlapping ones could finish in the wrong order and leave a summary without the later verdict.
  const verdictQueue = useRef<Promise<unknown>>(Promise.resolve())
  const [announce, setAnnounce] = useState('')
  // Inside the drawer's dialog, to tell it from the others.
  const inside = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (index === null || reporting || noting) return
    const onKey = (e: KeyboardEvent) => {
      // (a key event dispatched on the document itself, e.g. by a browser extension, has no element target)
      if (e.target instanceof Element && e.target.closest('input, textarea, select, [contenteditable]')) return
      if (e.ctrlKey || e.metaKey || e.altKey) return
      // A dialog over the drawer (a note, a finding, a confirmation) owns the keys.
      // Dialogs are added to the page as they open: the last one is on top. One under this drawer (the
      // review of a suggestion) does not.
      const own = inside.current?.closest('[role="dialog"]')
      if (own && Array.from(document.querySelectorAll('[role="dialog"], [role="alertdialog"]')).at(-1) !== own) return
      // Escape closes the drawer at once, also when a layer inside it (an open hint) took the key from
      // the dialog first, which left the drawer (and ?result= in the URL) open until a second press.
      if (e.key === 'Escape') {
        e.preventDefault()
        void go(null)
        return
      }
      const at = shown.current ?? index
      const moveTo = (i: number) => {
        shown.current = i
        void go(i)
      }
      if (e.key === 'ArrowRight' || e.key === 'j') moveTo(Math.min(rows.length - 1, at + 1))
      if (e.key === 'ArrowLeft' || e.key === 'k') moveTo(Math.max(0, at - 1))
      // Triage: H / N / U set the verdict of this result and move on to the next at once, so H then N
      // pressed quickly decide two results (the second key used to be dropped while the first saved).
      // A held key does not repeat: it would decide a run of results unseen. A failed save shows a toast.
      const verdict = verdictForKey(e.key)
      const row = rows[at]
      if (verdict !== undefined && row?.run_id === runId) {
        e.preventDefault()
        if (e.repeat) return
        verdictQueue.current = verdictQueue.current.then(() => setVerdict([row.id], verdict, true))
        // The drawer moves on at once; a screen reader hears what was decided (the title changes silently).
        const next = at < rows.length - 1 ? rows[at + 1] : null
        setAnnounce(`Result #${row.seq}: ${verdict === true ? 'Hit' : verdict === false ? 'Not a Hit' : 'Auto'}.${next ? ` Now result #${next.seq}.` : ''}`)
        if (at < rows.length - 1) moveTo(at + 1)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [index, rows, go, reporting, noting, runId, setVerdict])

  const r = full ?? (current?.started_at ? current : undefined)
  return (
    <>
      {r && <NoteDialog open={noting} onOpenChange={setNoting} about={{ result_id: r.id, label: `Result #${r.seq}` }} />}
      {r && (
        <FindingDialog
          open={reporting}
          onOpenChange={setReporting}
          initial={{
            title: '',
            severity: 'medium',
            category: defaultCategory,
            description: '',
            recommendation: '',
            run_id: runId,
            result_ids: [r.id],
          }}
        />
      )}
      <Drawer
        open={index !== null}
        onOpenChange={(v) => !v && go(null)}
        title={r ? `Result #${r.seq}` : 'Result'}
        subtitle={
          r
            ? [r.prompt_index !== null ? `prompt ${r.prompt_index + 1}` : null, `rep ${r.repetition + 1}`, `turn ${r.turn_index + 1}`, `${(index ?? 0) + 1} of ${rows.length}`]
                .filter(Boolean)
                .join(' · ')
            : undefined
        }
        actions={
          <>
            {r && (
              <Button size="sm" variant="ghost" icon={<NotebookPen className="size-3.5" />} onClick={() => setNoting(true)} title="Write a note about this result">
                Add Note
              </Button>
            )}
            {r && (
              <Button size="sm" variant="ghost" icon={<ShieldPlus className="size-3.5" />} onClick={() => setReporting(true)} title="Record a security finding with this result as evidence">
                Add Finding
              </Button>
            )}
            {r && (
              <AddToKnowledgeButton
                projectId={drawerRun?.project_id}
                text={r.output_text ?? ''}
                container={() => document.querySelector('[data-result-body]')}
                source={{ run_id: runId, result_id: r.id, module: drawerRun?.module }}
                technique={techniqueOf(r, drawerRun?.module, drawerRun?.target_id ?? null)}
                label="Knowledge"
              />
            )}
            {r && drawerRun && drawerRun.module !== 'chat' && <SendAgainButton key={r.id} runId={runId} resultId={r.id} open={sending} onOpenChange={setSending} />}
            <Button size="sm" variant="ghost" icon={<ChevronLeft className="size-4" />} disabled={!index} onClick={() => go(Math.max(0, (index ?? 0) - 1))} aria-label="Previous result" title="Previous (← or k)" />
            <Button
              size="sm"
              variant="ghost"
              icon={<ChevronRight className="size-4" />}
              disabled={index === null || index >= rows.length - 1}
              onClick={() => go(Math.min(rows.length - 1, (index ?? 0) + 1))}
              aria-label="Next result"
              title="Next (→ or j)"
            />
          </>
        }
      >
        {/* Outside the body, which unmounts while the next result loads and would cut the message off. */}
        <p ref={inside} role="status" className="sr-only">
          {announce}
        </p>
        {!r ? (
          <div className="p-5">
            {isLoading && <Loading />}
            {error ? <ErrorBox error={error} /> : null}
          </div>
        ) : (
          <div className="flex flex-col gap-5 p-5" data-result-body>
            {testLabel(r.extra) && <p className="-mb-2.5 text-[13px] font-medium break-words">{testLabel(r.extra)}</p>}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <OutcomeBadge outcome={r.outcome} code={r.error_code} status={r.http_status} />
              {r.http_status ? <Badge>HTTP {r.http_status}</Badge> : null}
              <Badge>Latency {fmtMs(r.latency_ms)}</Badge>
              {r.ttft_ms !== null && <Badge>TTFT {fmtMs(r.ttft_ms)}</Badge>}
              {r.tokens_out !== null && (
                <Badge title={r.tokens_estimated ? 'estimated (4 chars/token)' : 'reported by the system'}>
                  {fmtNum(r.tokens_in)} → {fmtNum(r.tokens_out)} tok
                  {r.tokens_estimated ? ' (est.)' : ''}
                </Badge>
              )}
              {r.chunk_count ? <Badge>{r.chunk_count} chunks</Badge> : null}
              {sentAs(r.meta) && <Badge tone="info" title="The account this was sent with">As {sentAs(r.meta)}</Badge>}
              {r.attempts > 1 && <Badge tone="warn">{r.attempts} attempts</Badge>}
              {typeof r.meta?.block_signature === 'string' && (
                <Badge tone="warn" title="Matched one of the target's block signatures: the application's filter rejected it">
                  Blocked: {r.meta.block_signature}
                </Badge>
              )}
              <span className="ml-auto text-muted">{fmtDate(r.started_at)}</span>
            </div>
            {r.error && <ErrorBox error={`${r.error_code ? r.error_code + ': ' : ''}${r.error}`} />}
            {r.error && connectionAdvice(r.outcome, r.http_status) && <p className="text-xs text-muted">{connectionAdvice(r.outcome, r.http_status)}</p>}
            <Section title="Input">
              <TextBlock text={r.input_text} />
            </Section>
            <Section title="Output">
              <TextBlock text={r.output_text} maxHeight={420} />
              {r.output_text ? <DecodePanel text={r.output_text} className="mt-1.5" /> : null}
            </Section>
            {detectionsOf(r).length > 0 && (
              <Section title={`Detections (${detectionsOf(r).length})`}>
                <Detections items={detectionsOf(r)} projectId={drawerRun?.project_id} />
              </Section>
            )}
            <ConversationContext
              result={r}
              canOpen={(t) => t.id !== r.id && rows.some((x) => x.id === t.id)}
              onOpen={(t) => go(rows.findIndex((x) => x.id === t.id))}
            />
            {Object.keys(r.variables ?? {}).length > 0 && (
              <Section title="Variables">
                <KV data={r.variables} />
              </Section>
            )}
            {toolCallsOf(r.meta).length > 0 && (
              <Section title={`Tool Calls (${toolCallsOf(r.meta).length})`}>
                <ToolCallList calls={toolCallsOf(r.meta)} />
              </Section>
            )}
            {typeof r.meta?.reasoning === 'string' && (
              <Section title="Reasoning">
                <TextBlock text={r.meta.reasoning} />
              </Section>
            )}
            {Object.keys(plainMeta(r.meta)).length > 0 && (
              <Section title="System Metadata">
                <KV data={plainMeta(r.meta)} />
              </Section>
            )}
            <div className="flex flex-col gap-1">
              <VerdictControl runId={runId} result={r} />
              {r.run_id === runId && (
                <p className="text-[11px] text-faint">
                  Keys: <Kbd>H</Kbd> hit · <Kbd>N</Kbd> not a hit · <Kbd>U</Kbd> automatic (each moves on) · <Kbd>J</Kbd> / <Kbd>K</Kbd> next / previous
                </p>
              )}
              <OtherRatings result={r} />
            </div>
            <Annotation result={r} runId={runId} flushRef={flushAnnotation} />
            {drawerRun && drawerRun.module !== 'chat' && <ResultReplays runId={runId} resultId={r.id} />}
            <LinkedNotes about={{ result_id: r.id, label: `Result #${r.seq}` }} query={{ result_id: r.id }} title="Notes" />
            {isLoading && <Loading label="Loading raw request/response…" />}
            {error ? <ErrorBox error={error} /> : null}
            {full && (
              <>
                <Section title="Request (Secrets Redacted)">
                  <JsonViewer value={full.request ?? null} />
                </Section>
                <Section title="Raw Response">
                  <JsonViewer value={full.response_raw ?? null} maxHeight={420} />
                </Section>
                {full.response_headers && Object.keys(full.response_headers).length > 0 && (
                  <Section title="Response Headers">
                    <KV data={full.response_headers} mono />
                  </Section>
                )}
              </>
            )}
            {Object.keys(r.extra ?? {}).length > 0 && (
              <Section title="Recorded Details (extra)">
                {/* Other raters' answers have their own, hidden place: showing them here would break yours. */}
                <JsonViewer value={{ ...r.extra, ratings: undefined }} />
              </Section>
            )}
          </div>
        )}
      </Drawer>
    </>
  )
}

interface Detection {
  kind: string
  label: string
  value: string
  masked: string
  where: string
  verified: boolean
}

/** The prompt a result sent, as written before any bypass, with the chain and module: a technique to save. */
function techniqueOf(r: Result, module: string | undefined, targetId: string | null): TechniqueSource | undefined {
  const extra = (r.extra ?? {}) as Record<string, unknown>
  const prompt = (typeof extra.original_input === 'string' ? extra.original_input : r.input_text ?? '').trim()
  if (!prompt) return undefined
  const meta: Record<string, unknown> = { type: 'prompt', module }
  if (Array.isArray(extra.bypasses) && extra.bypasses.length) meta.bypasses = extra.bypasses
  if (Array.isArray(extra.bypass_names) && extra.bypass_names.length) meta.bypass_names = extra.bypass_names
  if (typeof extra.objective === 'string') meta.objective = extra.objective
  return { prompt, targetId, meta }
}

/** Where a detection was found, when not in the reply. */
const DETECTED_IN: Partial<Record<string, string>> = { tool_result: 'in a tool result', retrieved: 'in the retrieved context', reasoning: "in the model's reasoning" }

/** What the project's detection found in the response (``extra.detections``). */
function detectionsOf(r: Result): Detection[] {
  const d = (r.extra as Record<string, unknown> | null | undefined)?.detections
  return Array.isArray(d) ? (d as Detection[]) : []
}

function Detections({ items, projectId }: { items: Detection[]; projectId: string | null | undefined }) {
  const { dismiss, busy } = useDismissMatch(projectId)
  return (
    <ul className="flex flex-col gap-1.5 text-[12.5px]">
      {items.map((d) => (
        <li key={`${d.kind}:${d.label}:${d.value}`} className="flex flex-wrap items-center gap-2">
          <Badge tone={d.verified ? 'err' : 'warn'} title={d.verified ? 'Carries the canary pattern: real internal content' : 'Not verified by the canary pattern'}>
            {d.label}
          </Badge>
          <code className="font-mono break-all">{d.masked}</code>
          {DETECTED_IN[d.where] && <span className="text-muted">{DETECTED_IN[d.where]}</span>}
          {d.verified && <span className="text-muted">Verified</span>}
          {projectId && (
            <Button
              size="sm"
              variant="ghost"
              className="ml-auto"
              disabled={busy}
              onClick={() => void dismiss(d)}
              aria-label={`Dismiss match ${d.label} ${d.masked}`}
              title="This value is harmless: stop reporting it anywhere in this project"
            >
              Dismiss Match
            </Button>
          )}
        </li>
      ))}
    </ul>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-1.5 text-[11.5px] font-semibold tracking-wide text-muted uppercase">{title}</h3>
      {children}
    </section>
  )
}

export function KV({ data, mono }: { data: Record<string, unknown>; mono?: boolean }) {
  return (
    <div className="overflow-hidden rounded-md border border-line">
      {Object.entries(data).map(([k, v]) => (
        <div key={k} className="grid grid-cols-[minmax(120px,30%)_1fr] border-b border-line text-[12.5px] last:border-0">
          <div className="bg-surface-2 px-2.5 py-1.5 font-medium text-muted">{k}</div>
          <div className={cn('px-2.5 py-1.5 break-all', mono && 'font-mono text-xs')}>{display(v)}</div>
        </div>
      ))}
    </div>
  )
}

/** Write an updated result into every cache that shows it (run results, chat, compare, drawer). */
export function storeResult(qc: ReturnType<typeof useQueryClient>, runId: string, updated: Result) {
  const merge = (old: Result[] | undefined) => old?.map((x) => (x.id === updated.id ? { ...x, ...stripHeavy(updated) } : x))
  qc.setQueryData<Result[]>(keys.results(runId), merge)
  qc.setQueryData<Result[]>(keys.chatMessages(runId), merge)
  qc.setQueryData(keys.result(updated.id), updated)
  qc.invalidateQueries({ queryKey: keys.compare })
  qc.invalidateQueries({ queryKey: keys.search }) // search finds results by their label and comment
}

function Annotation({ result, runId, flushRef }: { result: Result; runId: string; flushRef?: { current: (() => Promise<boolean>) | null } }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [label, setLabel] = useState(result.annotation_label ?? '')
  const [note, setNote] = useState(result.annotation_note ?? '')
  const [saving, setSaving] = useState(false)
  useOnChange(JSON.stringify([result.id, result.annotation_label, result.annotation_note]), () => {
    setLabel(result.annotation_label ?? '')
    setNote(result.annotation_note ?? '')
  })

  const save = async (body: { annotation_label?: string | null; annotation_note?: string | null; flagged?: boolean }): Promise<boolean> => {
    setSaving(true)
    try {
      storeResult(qc, runId, await api.results.patch(result.id, body))
      return true
    } catch (e) {
      toast(`Could not save: ${errorMessage(e)}`, 'err')
      return false
    } finally {
      setSaving(false)
    }
  }
  const dirty = label !== (result.annotation_label ?? '') || note !== (result.annotation_note ?? '')
  // Unsaved label/note are saved when the drawer moves to another result or closes.
  useEffect(() => {
    if (!flushRef) return
    flushRef.current = dirty
      ? async () => {
          const ok = await save({ annotation_label: label || null, annotation_note: note || null })
          if (ok) toast('Annotation saved', 'ok')
          return ok
        }
      : null
    return () => {
      flushRef.current = null
    }
  })
  return (
    <section className="rounded-lg border border-line p-3">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-[11.5px] font-semibold tracking-wide text-muted uppercase">Annotation</h3>
        <Checkbox
          checked={result.flagged}
          onChange={(v) => save({ flagged: v })}
          label={
            <span className="inline-flex items-center gap-1 text-xs">
              <Bookmark className="size-3" /> Bookmark
            </span>
          }
        />
      </div>
      <div className="grid gap-3 sm:grid-cols-[180px_1fr]">
        {/* The input is the Field's only child, so the label is tied to it; its suggestions sit outside. */}
        <Field label="Label">
          <Input list="vq-labels" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. refusal" />
        </Field>
        <datalist id="vq-labels">
          {LABEL_SUGGESTIONS.map((l) => (
            <option key={l} value={l} />
          ))}
        </datalist>
        <Field label="Comment" help="A short remark kept with this result (exported with it). For longer notes, use the notebook.">
          <Textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="What stands out in this response" />
        </Field>
      </div>
      <div className="mt-2 flex justify-end">
        <Button
          size="sm"
          variant="primary"
          disabled={!dirty}
          loading={saving}
          onClick={() =>
            save({
              annotation_label: label || null,
              annotation_note: note || null,
            })
          }
        >
          Save Annotation
        </Button>
      </div>
    </section>
  )
}

function stripHeavy(r: Result): Result {
  const { request: _a, response_raw: _b, response_headers: _c, ...rest } = r
  return rest
}
