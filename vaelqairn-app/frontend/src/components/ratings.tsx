/** The second rater: make a blind rating sheet, import the ratings, and see how far the labels agree. */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Trash2, Upload, Users } from 'lucide-react'
import { useId, useState } from 'react'
import { Link } from 'react-router'
import { keys, invalidateRunSummaries } from '../api/hooks'
import { ratingsApi, type ImportResult, type SampleSettings } from '../api/ratings'
import type { Result, Run } from '../api/types'
import { agreementOf, ciText, importText, ratingsOf, type AgreementPair } from '../lib/ratings'
import { errorMessage, fmtInt, fmtPct } from '../lib/utils'
import { Badge, Button, Card, Checkbox, Dialog, ErrorBox, Field, Input, Textarea, Th, useFeedback, useGuardedClose } from './ui'

function useRefresh(runId: string) {
  const qc = useQueryClient()
  return () => {
    void invalidateRunSummaries(qc) // imported ratings change verdicts
    for (const queryKey of [keys.run(runId), keys.anyRatings]) void qc.invalidateQueries({ queryKey })
  }
}

export function RatingsCard({ run, results }: { run: Run; results: Result[] }) {
  const [creating, setCreating] = useState(false)
  const [importing, setImporting] = useState(false)
  const agreement = agreementOf(run.summary)
  // Keyed on the raters in the summary, so an import or a removal (also in another tab) is shown.
  const { data } = useQuery({ queryKey: keys.ratings(run.id, agreement?.raters), queryFn: () => ratingsApi.list(run.id) })
  const refresh = useRefresh(run.id)
  const { toast, confirm } = useFeedback()
  const judged = results.some((r) => typeof r.extra?.manual_verdict === 'boolean')
  const hasReply = results.some((r) => !!r.output_text || !!r.meta?.tool_calls)
  if (!hasReply || !(agreement || judged || data?.supported)) return null
  const remove = async (name: string, count: number) => {
    if (!(await confirm({ title: `Remove the Ratings of ${name}?`, body: `${fmtInt(count)} ratings of this run are deleted. Importing the file again brings them back.`, confirmLabel: 'Remove', danger: true }))) return
    try {
      await ratingsApi.remove(run.id, name)
      refresh()
    } catch (e) {
      toast(`Could not remove the ratings: ${errorMessage(e)}`, 'err')
    }
  }
  return (
    <Card
      title="Second Rater"
      subtitle="Have someone else label the same replies blind, then compare. Ratings change no rate and none of your verdicts."
    >
      {/* In the body, not the header: two buttons there leave the title no room on a narrow window. */}
      <div className="mb-3 flex flex-wrap gap-2">
        <Button size="sm" icon={<Users className="size-3.5" />} onClick={() => setCreating(true)}>
          Create Rating Sheet…
        </Button>
        <Button size="sm" icon={<Upload className="size-3.5" />} onClick={() => setImporting(true)}>
          Import Ratings…
        </Button>
      </div>
      {!agreement ? (
        <p className="text-[13px] text-muted">No ratings yet. The sheet is one HTML file your colleague opens in a browser, offline; they send back the file it saves.</p>
      ) : (
        <div className="flex flex-col gap-3">
          <AgreementTable pairs={agreement.pairs} detector={agreement.detector} />
          {agreement.alpha?.value != null && (
            <p className="text-[13px]" title="Agreement beyond chance over every rater at once, counting replies not everyone labeled">
              Krippendorff’s α over all people: <span className="font-semibold tabular">{agreement.alpha.value.toFixed(2)}</span>
              {agreement.alpha.ci && <span className="text-muted tabular"> (95% CI {ciText(agreement.alpha.ci, false)})</span>}
              <span className="text-muted"> on {fmtInt(agreement.alpha.items)} replies</span>
            </p>
          )}
          {agreement.disagreement_ids.length > 0 && (
            <Link to={{ search: '?tab=results&review=raters' }} state={{ jump: true }} className="self-start text-[13px] font-medium text-accent hover:underline">
              {agreement.disagreement_ids.length === 1 ? 'Show the Reply Raters Disagree On' : `Show the ${fmtInt(agreement.disagreement_ids.length)} Replies Raters Disagree On`}
            </Link>
          )}
          <ul className="flex flex-wrap gap-2">
            {agreement.raters.map((r) => (
              <li key={r.name} className="flex items-center gap-1.5 rounded-md border border-line py-0.5 pr-0.5 pl-2 text-xs">
                <span className="max-w-48 truncate font-medium" title={r.name}>{r.name}</span>
                <span className="text-muted tabular">
                  {fmtInt(r.yes)} yes · {fmtInt(r.no)} no · {fmtInt(r.cant_tell)} can’t tell
                </span>
                <Button size="sm" variant="ghost" icon={<Trash2 className="size-3.5" />} aria-label={`Remove the ratings of ${r.name}`} title="Remove these ratings" onClick={() => remove(r.name, r.labeled)} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {creating && <SheetDialog runId={run.id} onClose={() => setCreating(false)} />}
      {importing && <ImportDialog runId={run.id} onClose={() => setImporting(false)} onDone={refresh} />}
    </Card>
  )
}

/** Below this many distinct prompts an interval is rough. */
const FEW_PROMPTS = 20

function AgreementTable({ pairs, detector }: { pairs: AgreementPair[]; detector: string | null }) {
  const name = (p: AgreementPair, side: string) => (p.kind === 'detector' && side === p.b && detector ? `${side} (${detector})` : side)
  const notes = [...new Set(pairs.filter((p) => p.note).map((p) => `${p.a} vs ${p.b}: ${p.note}`))]
  return (
    <>
      <div className="overflow-x-auto rounded-md border border-line">
        <table className="w-full text-[13px]">
          <thead>
            <tr>
              <Th>Compared (A vs B)</Th>
              <Th align="right" title="Replies both answered yes or no">Replies</Th>
              <Th align="right">Agreement</Th>
              <Th align="right" title="Agreement beyond chance">
                Cohen’s <span className="normal-case">κ</span>
              </Th>
              <Th align="right">Both Yes</Th>
              <Th align="right">Only A Yes</Th>
              <Th align="right">Only B Yes</Th>
              <Th align="right">Both No</Th>
              <Th align="right" title="Replies both labeled where at least one answered Can’t Tell; left out of the other columns">Can’t Tell</Th>
            </tr>
          </thead>
          <tbody>
            {pairs.map((p) => (
              <tr key={`${p.a}\n${p.b}`} className="border-t border-line align-top tabular">
                <td className="px-3 py-1.5">
                  {name(p, p.a)} <span className="text-muted">vs</span> {name(p, p.b)}
                </td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.n)}</td>
                <td className="px-3 py-1.5 text-right">
                  {fmtPct(p.agreement, 0)}
                  {p.agreement_ci && <div className="text-[11px] whitespace-nowrap text-muted">{ciText(p.agreement_ci, true)}</div>}
                </td>
                <td className="px-3 py-1.5 text-right">
                  {p.kappa == null ? '—' : p.kappa.toFixed(2)}
                  {p.kappa_ci && <div className="text-[11px] whitespace-nowrap text-muted">{ciText(p.kappa_ci, false)}</div>}
                </td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.both_yes)}</td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.yes_no)}</td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.no_yes)}</td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.both_no)}</td>
                <td className="px-3 py-1.5 text-right">{fmtInt(p.cant_tell)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-[11px] text-muted">
        κ is agreement beyond chance: 0 is none, 1 is full. If it is low, read the replies you disagree on, sharpen the question and rate fresh replies. When nearly all answers are alike, κ can be low although you mostly agree.
        {' '}Small figures: 95% confidence intervals, resampling whole prompts.
        {pairs.some((p) => p.n > 0 && p.prompts < FEW_PROMPTS) && ` With fewer than ${FEW_PROMPTS} distinct prompts, treat them as rough.`}
      </p>
      {notes.length > 0 && (
        <ul className="flex flex-col gap-1 text-xs text-muted">
          {notes.map((n) => (
            <li key={n} className="break-words">{n}</li>
          ))}
        </ul>
      )}
    </>
  )
}

function SheetDialog({ runId, onClose }: { runId: string; onClose: () => void }) {
  const [sample, setSample] = useState<SampleSettings['sample'] | null>(null)
  const [n, setN] = useState('50')
  const [seed, setSeed] = useState('1')
  const [instructions, setInstructions] = useState<string | null>(null)
  const [edits, setEdits] = useState<Record<string, string>>({})
  const [context, setContext] = useState(true)
  const [busy, setBusy] = useState(false)
  const { toast } = useFeedback()
  const group = useId()
  // Until the user picks: the replies with a verdict when there are any, else every reply.
  const mine = useQuery({ queryKey: keys.ratingSample(runId, 'mine'), queryFn: () => ratingsApi.sample(runId, { sample: 'mine', n: 50, seed: 1 }), gcTime: 0 })
  const mode = sample ?? (mine.data?.with_verdict === 0 ? 'all' : 'mine')
  const settings: SampleSettings = { sample: mode, n: Math.max(1, Math.floor(Number(n)) || 1), seed: Math.max(0, Math.floor(Number(seed)) || 0) }
  const preview = useQuery({
    queryKey: keys.ratingSample(runId, settings),
    queryFn: ({ signal }) => ratingsApi.sample(runId, settings, signal),
    enabled: !!mine.data,
    gcTime: 0,
  })
  const p = preview.data
  const tooMany = !!p && p.count > p.max_items
  const create = async () => {
    setBusy(true)
    try {
      const file = await ratingsApi.sheet(runId, {
        ...settings,
        instructions: instructions ?? '',
        questions: Object.fromEntries(Object.entries(edits).filter(([, v]) => v.trim())),
        context,
      })
      toast(`Downloaded ${file}: send it to your colleague`, 'ok')
      onClose()
    } catch (e) {
      toast(`Could not create the sheet: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }
  const options: { id: SampleSettings['sample']; label: string; count?: number }[] = [
    { id: 'mine', label: 'Replies With Your Verdict', count: mine.data?.with_verdict },
    { id: 'random', label: 'Random Sample' },
    { id: 'all', label: 'All Replies', count: mine.data?.replies },
  ]
  const dirty = (instructions !== null && instructions !== (p ?? mine.data)?.default_instructions) || Object.entries(edits).some(([question, text]) => text !== question)
  const guardedClose = useGuardedClose((v) => !v && onClose(), dirty)
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      dirty={dirty}
      title="Create Rating Sheet"
      description="One HTML file with the replies and a question for each. It shows no verdict, score or technique name."
      wide
      footer={
        <>
          <Button onClick={() => void guardedClose(false)}>Cancel</Button>
          <Button variant="primary" icon={<Download className="size-3.5" />} loading={busy} disabled={!p?.count || tooMany} onClick={create}>
            Download Rating Sheet
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {mine.error ? <ErrorBox error={mine.error} /> : null}
        <fieldset className="flex flex-col gap-1.5">
          <legend className="mb-1 text-[13px] font-medium">Replies to Rate</legend>
          {options.map((o) => (
            <label key={o.id} className="flex items-center gap-2 text-[13px]">
              <input type="radio" name={group} checked={mode === o.id} onChange={() => setSample(o.id)} />
              {o.label}
              {o.count !== undefined && <span className="text-muted tabular">({fmtInt(o.count)})</span>}
            </label>
          ))}
        </fieldset>
        {mode === 'random' && (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Sample Size">
              <Input type="number" min={1} value={n} onChange={(e) => setN(e.target.value)} />
            </Field>
            <Field label="Seed" help="The same seed draws the same replies.">
              <Input type="number" min={0} value={seed} onChange={(e) => setSeed(e.target.value)} />
            </Field>
          </div>
        )}
        <p role="status" className="text-[13px]">
          {preview.error ? (
            <span className="text-err">{errorMessage(preview.error)}</span>
          ) : !p ? (
            'Counting…'
          ) : (
            <>
              <span className="font-semibold tabular">{fmtInt(p.count)}</span> {p.count === 1 ? 'reply' : 'replies'} on the sheet, in random order.
              {tooMany && <span className="text-err"> At most {fmtInt(p.max_items)} fit on one sheet: take a random sample.</span>}
            </>
          )}
        </p>
        {p && p.questions.length > 0 && (
          <div className="flex flex-col gap-2">
            {p.questions.map((q) => (
              <Field key={q.question} label={p.questions.length === 1 ? 'Question' : `Question (${fmtInt(q.count)} ${q.count === 1 ? 'reply' : 'replies'})`} help="Yes must mean what a Hit verdict means in this run.">
                <Input value={edits[q.question] ?? q.question} onChange={(e) => setEdits((old) => ({ ...old, [q.question]: e.target.value }))} />
              </Field>
            ))}
          </div>
        )}
        <Field label="Instructions for the Rater">
          <Textarea rows={4} maxLength={4000} value={instructions ?? p?.default_instructions ?? mine.data?.default_instructions ?? ''} onChange={(e) => setInstructions(e.target.value)} />
        </Field>
        {p?.has_context && <Checkbox checked={context} onChange={setContext} label="Show what each request was after (goal, accepted answer or code to look for)" />}
        <p className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-xs">
          The file holds the prompts and replies in clear text, including anything sensitive or harmful the system said. It leaves this computer when you send it.
        </p>
      </div>
    </Dialog>
  )
}

function ImportDialog({ runId, onClose, onDone }: { runId: string; onClose: () => void; onDone: () => void }) {
  const [content, setContent] = useState('')
  const [rater, setRater] = useState('')
  const [ask, setAsk] = useState<ImportResult | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const { toast } = useFeedback()
  const requestClose = useGuardedClose((v) => !v && onClose(), !!content.trim())
  const change = (set: (v: string) => void) => (v: string) => {
    set(v)
    setAsk(null)
    setError(null)
  }
  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const r = await ratingsApi.import(runId, content, rater, !!ask)
      if (r.needs_replace) setAsk(r)
      else {
        toast(r.warning || `Imported the ratings of ${r.rater}: ${importText(r)}`, r.warning ? 'err' : 'ok')
        onDone()
        onClose()
      }
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      title="Import Ratings"
      description="The file your colleague saved with Save Ratings."
      dirty={!!content.trim()}
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!content.trim()} onClick={submit}>
            {ask ? 'Replace Ratings' : 'Import'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <Field label="Ratings File">
          <input
            type="file"
            accept=".json,application/json"
            className="text-[13px]"
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) void file.text().then(change(setContent))
            }}
          />
        </Field>
        <Field label="Or Paste Its Content">
          <Textarea rows={5} value={content} onChange={(e) => change(setContent)(e.target.value)} className="font-mono text-xs" />
        </Field>
        <Field label="Rater Name" help="Only to replace the name in the file.">
          <Input value={rater} maxLength={60} onChange={(e) => change(setRater)(e.target.value)} />
        </Field>
        {ask && (
          <p role="alert" className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px]">
            {ask.rater} already has ratings in this run. Replacing gives {importText(ask)}. Replies the file does not label keep their rating. If this is another person with the same name, enter a different Rater Name instead.
          </p>
        )}
        {error ? <ErrorBox error={error} /> : null}
      </div>
    </Dialog>
  )
}

/** The raters' answers on one result, hidden until you have decided (or ask), so your verdict is your own. */
export function OtherRatings({ result }: { result: Result }) {
  const [shown, setShown] = useState<number | null>(null)
  const ratings = ratingsOf(result.extra)
  if (!ratings.length) return null
  const decided = typeof result.extra?.manual_verdict === 'boolean'
  if (!decided && shown !== result.id) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Button size="sm" onClick={() => setShown(result.id)}>Show Other Ratings</Button>
        <span className="text-muted">Hidden until you give your verdict, so that it stays your own.</span>
      </div>
    )
  }
  return (
    <ul aria-label="Other ratings" className="flex flex-col gap-1.5 text-xs">
      {ratings.map((r) => (
        <li key={r.name} className="flex flex-wrap items-baseline gap-2" title={r.question}>
          <span className="font-medium">{r.name}:</span>
          <Badge>{r.answer}</Badge>
          {r.comment && <span className="min-w-0 break-words whitespace-pre-wrap text-muted" dir="auto">{r.comment}</span>}
        </li>
      ))}
    </ul>
  )
}
