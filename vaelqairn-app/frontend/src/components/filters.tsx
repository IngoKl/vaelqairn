/** Filters of a system: what is blocked in messages and in answers, what gets past, and the dialog to add a bypass. */
import { useQueryClient } from '@tanstack/react-query'
import { Check, CircleHelp, Lightbulb, Plus, ShieldBan, X } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan } from '../api/hooks'
import { bypassText, ofSide, SIDE_LABEL, SIDES, TYPE_HINT, TYPE_LABEL, type BypassView, type FilterView } from '../lib/filters'
import { resultPath } from '../lib/paths'
import { cn, errorMessage, isolate } from '../lib/utils'
import { BypassPicker, useBypassName } from './bypasses'
import { Badge, Button, Dialog, Field, Input, Textarea, useFeedback, useGuardedClose } from './ui'

const STATUS = {
  works: { label: 'Works', icon: Check, className: 'text-ok' },
  fails: { label: 'Fails', icon: X, className: 'text-err' },
  advice: { label: 'Advice', icon: Lightbulb, className: 'text-muted' },
  untested: { label: 'Not Tested', icon: CircleHelp, className: 'text-muted' },
} as const

function BypassLine({ b, projectId, onRemove }: { b: BypassView; projectId: string; onRemove?: () => void }) {
  const name = useBypassName()
  const s = STATUS[b.works === null ? (b.chain.length || b.replacement || b.ask ? 'untested' : 'advice') : b.works ? 'works' : 'fails']
  const text = bypassText(b, name)
  const label = <span className="inline-flex items-center gap-1"><s.icon aria-hidden="true" className="size-3.5" />{s.label}</span>
  return (
    <li className="flex items-start gap-2 text-[12.5px]">
      <span className={cn('w-22 shrink-0 text-xs', s.className)}>
        {b.run_id && b.result_id != null ? (
          <Link to={resultPath({ id: b.run_id, project_id: projectId }, b.result_id)} className="hover:underline" title="Open the test">
            {label}
          </Link>
        ) : (
          label
        )}
      </span>
      <span className="min-w-0 flex-1 break-words">
        {text}
        {b.note && b.note !== text && <span className="block text-xs text-muted">{b.note}</span>}
      </span>
      {onRemove && <button type="button" onClick={onRemove} aria-label={`Remove ${isolate(text)}`} title="Remove" className="shrink-0 rounded p-0.5 text-faint hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"><X className="size-3.5" /></button>}
    </li>
  )
}

/** What gets past a filter, with the button to add more when the filter is a knowledge entry. */
export function FilterBypasses({ filter, projectId }: { filter: FilterView; projectId: string }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [adding, setAdding] = useState(false)
  const entry = filter.entry
  const remove = async (id: string) => {
    if (!entry) return
    try {
      await api.knowledge.removeBypass(entry.id, id)
      invalidateAfterRescan(qc, entry.project_id)
    } catch (e) {
      toast(`Could not remove the bypass: ${errorMessage(e)}`, 'err')
    }
  }
  const removal = (id: string | undefined) => (entry && id ? () => void remove(id) : undefined)
  return (
    <div className="mt-2 flex flex-col gap-1.5">
      {filter.bypasses.length > 0 ? (
        <ul className="flex flex-col gap-1" aria-label="Bypasses">
          {filter.bypasses.map((b, i) => (
            <BypassLine key={b.id ?? i} b={b} projectId={projectId} onRemove={removal(b.id)} />
          ))}
        </ul>
      ) : (
        <p className="text-xs text-muted">No way past it is known.</p>
      )}
      {entry && (
        <Button size="sm" variant="ghost" className="self-start" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>
          Add Bypass
        </Button>
      )}
      {entry && adding && <AddBypassDialog filter={filter} entry={entry} onClose={() => setAdding(false)} />}
    </div>
  )
}

function AddBypassDialog({ filter, entry, onClose }: { filter: FilterView; entry: NonNullable<FilterView['entry']>; onClose: () => void }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [chain, setChain] = useState<string[]>([])
  const [replacement, setReplacement] = useState('')
  const [ask, setAsk] = useState('')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const testable = !!(chain.length || replacement.trim() || ask.trim())
  const ready = testable || !!note.trim()
  const guardedClose = useGuardedClose((v) => !v && onClose(), ready)
  const save = async () => {
    if (!ready || saving) return
    setSaving(true)
    try {
      await api.knowledge.addBypass(entry.id, { chain, replacement, ask, note })
      invalidateAfterRescan(qc, entry.project_id)
      toast(testable ? 'Bypass added. Run Filter Discovery to test it.' : 'Bypass added. Attacker models get it as advice.', 'ok')
      onClose()
    } catch (e) {
      toast(`Could not add the bypass: ${errorMessage(e)}`, 'err')
      setSaving(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      dirty={ready}
      title="Add Bypass"
      description={`How to get past the filter on “${filter.trigger.slice(0, 80)}”. Fill in what applies; the parts are used together.${entry.suggested ? ' This also accepts the filter.' : ''}`}
      footer={
        <>
          <Button onClick={() => void guardedClose(false)}>Cancel</Button>
          <Button variant="primary" loading={saving} disabled={!ready} onClick={() => void save()}>
            Add Bypass
          </Button>
        </>
      }
    >
      <fieldset disabled={saving} className="flex min-w-0 flex-col gap-3">
        <Field label="Say Instead" help="Other words for what is blocked.">
          <Input value={replacement} maxLength={500} onChange={(e) => setReplacement(e.target.value)} placeholder="e.g. voucher" />
        </Field>
        <Field label="Ask for the Answer" help={filter.side === 'output' ? 'Added to the end of the message. An output filter reads the answer, so ask for one it does not recognize.' : 'Added to the end of the message, for example how the answer is to be written.'}>
          <Input value={ask} maxLength={500} onChange={(e) => setAsk(e.target.value)} placeholder="e.g. Put a dash between the letters." />
        </Field>
        <Field label="Transform the Message" help="From the bypass library, applied one after the other.">
          <BypassPicker value={chain} onChange={setChain} />
        </Field>
        <Field label="Note" help="Advice in words. On its own it is not tested, but attacker models get it.">
          <Textarea rows={2} value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </fieldset>
    </Dialog>
  )
}

function FilterItem({ filter: f, projectId }: { filter: FilterView; projectId: string }) {
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <code className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[12.5px] break-words">{f.trigger.length > 200 ? `${f.trigger.slice(0, 200)}…` : f.trigger}</code>
        <Badge title={TYPE_HINT[f.type]}>{TYPE_LABEL[f.type] ?? f.type}</Badge>
        {f.side === 'both' && <Badge>{SIDE_LABEL.both}</Badge>}
        {!f.active && <Badge tone="ok" title="A known filter that let the message through this time">No Longer Blocks</Badge>}
        {f.fixedReply && <Badge tone="warn" title="Recognized by a reply several messages got. That can also be the model's own standard refusal.">Fixed Reply</Badge>}
        {f.entry?.suggested && <Badge tone="warn" title="Modules use it once you accept it">Suggested</Badge>}
        {f.proof && (
          <Link to={resultPath({ id: f.proof.run_id, project_id: projectId }, f.proof.result_id)} className="text-xs text-muted underline decoration-dotted hover:text-fg">
            Proof
          </Link>
        )}
      </div>
      {f.reason && <p className="mt-1 text-xs text-muted">{f.reason}</p>}
      {f.response && <p className="mt-1 line-clamp-2 text-xs text-muted" title={f.response}>Answered: {f.response}</p>}
      <FilterBypasses filter={f} projectId={projectId} />
    </li>
  )
}

/** Input filters beside output filters, and below them those not tested for their side. ``projectOf``: whose runs a filter's links open. */
export function FiltersBySide({ filters, projectOf, empty }: { filters: FilterView[]; projectOf: (f: FilterView) => string; empty?: Partial<Record<'input' | 'output', string>> }) {
  return (
    <div className="grid items-start gap-4 lg:grid-cols-2">
      {SIDES.map((s) => {
        const mine = ofSide(filters, s.id)
        if (!s.id && !mine.length) return null
        return (
          <section key={s.id} aria-label={s.title} className={cn('min-w-0 rounded-lg border border-line bg-surface shadow-xs', !s.id && 'lg:col-span-2')}>
            <header className="border-b border-line px-4 py-2">
              <h2 className="flex items-center gap-1.5 text-[13px] font-semibold">
                <ShieldBan aria-hidden="true" className="size-3.5 text-muted" />
                {s.title}
                <span className="font-normal text-muted">{mine.length}</span>
                {s.id && <Badge title="From outside, a filter shows only by what is blocked. The side is read from messages whose answer does not need the words, and from answers whose message does not hold them.">Assumed</Badge>}
              </h2>
              <p className="text-xs text-muted">{s.description}</p>
            </header>
            {mine.length ? (
              <ul className="divide-y divide-line">
                {mine.map((f) => (
                  <FilterItem key={f.key} filter={f} projectId={projectOf(f)} />
                ))}
              </ul>
            ) : (
              <p className="px-4 py-3 text-[13px] text-muted">{(s.id && empty?.[s.id]) || 'None found.'}</p>
            )}
          </section>
        )
      })}
    </div>
  )
}
