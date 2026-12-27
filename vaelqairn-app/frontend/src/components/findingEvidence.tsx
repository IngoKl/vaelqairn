/** What a researcher adds to a finding: screenshots and other files, and evidence typed by hand. */
import { useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Download, FileText, Pencil, Plus, Trash, Upload } from 'lucide-react'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { api } from '../api/client'
import { keys, useDownload } from '../api/hooks'
import type { Attachment, Finding, ManualEvidence, ManualFields } from '../api/types'
import { useResetOnOpen } from '../lib/useOnChange'
import { fmtBytes } from '../lib/chatUpload'
import { cn, errorMessage, fmtDate, isolate } from '../lib/utils'
import { TextBlock } from './JsonViewer'
import { Button, Dialog, Field, Input, Textarea, useFeedback, useGuardedClose } from './ui'

/** The server's limit. It refuses a larger upload without reading it, which the browser reports as a lost connection. */
const MAX_FILE_BYTES = 10_000_000

/** Refresh what shows findings after one changed. */
function useChanged() {
  const qc = useQueryClient()
  return useCallback(() => qc.invalidateQueries({ queryKey: keys.findings }), [qc])
}

export function AttachmentsSection({ finding }: { finding: Finding }) {
  const changed = useChanged()
  const { toast, confirm } = useFeedback()
  const [busy, setBusy] = useState(0)
  const [over, setOver] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const section = useRef<HTMLElement>(null)
  const hint = useId()
  const files = finding.attachments ?? []
  const id = finding.id

  const upload = useCallback(
    async (list: File[]) => {
      // One after the other: the server numbers them in the order they arrive.
      for (const file of list) {
        if (file.size > MAX_FILE_BYTES) {
          toast(`Could not attach ${isolate(file.name)}: File too large (max ${fmtBytes(MAX_FILE_BYTES)})`, 'err')
          continue
        }
        setBusy((n) => n + 1)
        try {
          await api.findings.addAttachment(id, file)
          toast(`Attached ${isolate(file.name)}`, 'ok')
        } catch (e) {
          toast(`Could not attach ${isolate(file.name)}: ${errorMessage(e)}`, 'err')
        } finally {
          setBusy((n) => n - 1)
          await changed()
        }
      }
    },
    [id, toast, changed],
  )

  useEffect(() => {
    const paste = (e: ClipboardEvent) => {
      const pasted = [...(e.clipboardData?.files ?? [])]
      if (!pasted.length) return // text goes where the cursor is
      // Not while another dialog (editing the finding, a note) lies over this one.
      const dialog = (e.target as Element | null)?.closest?.('[role="dialog"]')
      if (dialog && !dialog.contains(section.current)) return
      e.preventDefault()
      void upload(pasted)
    }
    // A file dropped beside the zone would otherwise open in place of the app.
    const keep = (e: DragEvent) => {
      if (e.dataTransfer?.types.includes('Files')) e.preventDefault()
    }
    document.addEventListener('paste', paste)
    document.addEventListener('dragover', keep)
    document.addEventListener('drop', keep)
    return () => {
      document.removeEventListener('paste', paste)
      document.removeEventListener('dragover', keep)
      document.removeEventListener('drop', keep)
    }
  }, [upload])

  const act = async (what: string, fn: () => Promise<unknown>) => {
    try {
      await fn()
    } catch (e) {
      toast(`Could not ${what}: ${errorMessage(e)}`, 'err')
    }
    await changed()
  }
  const move = (i: number, d: -1 | 1) => {
    const ids = files.map((a) => a.id)
    ;[ids[i], ids[i + d]] = [ids[i + d], ids[i]]
    void act('reorder the files', () => api.findings.orderAttachments(id, ids))
  }

  return (
    <section ref={section} className="flex flex-col gap-2">
      <h3 className="text-xs font-medium text-muted uppercase">Attachments ({files.length})</h3>
      {files.map((a, i) => (
        <AttachmentRow
          key={a.id}
          a={a}
          findingId={id}
          first={i === 0}
          last={i === files.length - 1}
          onMove={(d) => move(i, d)}
          onCaption={(caption) => void act('save the caption', () => api.findings.captionAttachment(id, a.id, caption))}
          onRemove={async () => {
            if (await confirm({ title: 'Delete This File?', body: `“${a.filename}” is removed from the finding.`, confirmLabel: 'Delete', danger: true }))
              await act('delete the file', () => api.findings.removeAttachment(id, a.id))
          }}
        />
      ))}
      <button
        type="button"
        aria-describedby={hint}
        onClick={() => input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          void upload([...e.dataTransfer.files])
        }}
        className={cn('flex flex-col items-center gap-1 rounded-lg border border-dashed border-line px-3 py-4 text-center text-[13px] hover:border-accent hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-accent', over && 'border-accent bg-surface-2')}
      >
        <Upload className="size-4 text-muted" />
        <span>Choose Files, Drop Them Here or Paste a Screenshot (Ctrl+V)</span>
      </button>
      <input
        ref={input}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          const chosen = [...(e.target.files ?? [])]
          e.target.value = '' // the same file can be chosen again
          void upload(chosen)
        }}
      />
      <p id={hint} className="text-[11.5px] text-muted">
        Screenshots and files can show passwords, tokens and personal data. They go into the report and the exports as they are: check them first.
      </p>
      <p role="status" className="sr-only">
        {busy > 0 ? 'Uploading…' : ''}
      </p>
    </section>
  )
}

function AttachmentRow({ a, findingId, first, last, onMove, onCaption, onRemove }: { a: Attachment; findingId: string; first: boolean; last: boolean; onMove: (d: -1 | 1) => void; onCaption: (v: string) => void; onRemove: () => void }) {
  const [caption, setCaption] = useState(a.caption)
  const download = useDownload() // not a plain link: a deleted file gives a toast, not an error page
  const name = isolate(a.filename)
  const url = api.findings.attachmentUrl(findingId, a.id)
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line p-3">
      <div className="flex items-center gap-2 text-[11px] text-muted">
        <FileText className="size-3.5 shrink-0" />
        <span className="min-w-0 flex-1 truncate" title={`SHA-256 ${a.sha256}`}>
          {a.filename} · {fmtBytes(a.size)}
        </span>
        <Button size="xs" variant="ghost" icon={<ArrowUp className="size-3.5" />} disabled={first} onClick={() => onMove(-1)} aria-label={`Move ${name} up`} title="Move up" />
        <Button size="xs" variant="ghost" icon={<ArrowDown className="size-3.5" />} disabled={last} onClick={() => onMove(1)} aria-label={`Move ${name} down`} title="Move down" />
        <Button size="xs" variant="ghost" icon={<Download className="size-3.5" />} onClick={() => void download(api.findings.attachmentUrl(findingId, a.id, true), a.filename)} aria-label={`Download ${name}`} title="Download" />
        <Button size="xs" variant="ghost" icon={<Trash className="size-3.5" />} onClick={onRemove} aria-label={`Delete ${name}`} title="Delete" />
      </div>
      {a.media_type.startsWith('image/') && (
        <a href={url} target="_blank" rel="noreferrer" title="Open full size" className="self-start rounded focus-visible:outline-2 focus-visible:outline-accent">
          <img src={url} alt={a.caption || a.filename} className="max-h-64 max-w-full rounded border border-line" />
        </a>
      )}
      <Input value={caption} maxLength={500} placeholder="Caption: what does it show?" aria-label={`Caption of ${name}`} onChange={(e) => setCaption(e.target.value)} onBlur={() => caption.trim() !== a.caption && onCaption(caption)} onKeyDown={(e) => e.key === 'Enter' && e.currentTarget.blur()} />
    </div>
  )
}

const FIELDS: { key: keyof ManualFields; label: string; placeholder: string }[] = [
  { key: 'input', label: 'Request or Input', placeholder: 'What was sent or done, e.g. a request copied from a proxy' },
  { key: 'output', label: 'Response or Output', placeholder: 'What came back or happened' },
  { key: 'comment', label: 'Comment', placeholder: 'What this shows' },
]

export function ManualEvidenceSection({ finding }: { finding: Finding }) {
  const changed = useChanged()
  const { toast, confirm } = useFeedback()
  const [editing, setEditing] = useState<ManualEvidence | 'new' | null>(null)
  const entries = finding.evidence.filter((e): e is ManualEvidence => e.kind === 'manual')
  const remove = async (entry: ManualEvidence) => {
    if (!(await confirm({ title: 'Delete This Evidence?', body: 'What you typed is removed from the finding.', confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.findings.removeManual(finding.id, entry.id)
    } catch (e) {
      toast(`Could not delete the evidence: ${errorMessage(e)}`, 'err')
    }
    await changed()
  }
  return (
    <section className="flex flex-col gap-2">
      <div className="flex items-center gap-2">
        <h3 className="text-xs font-medium text-muted uppercase">Evidence Added by Hand ({entries.length})</h3>
        <Button size="xs" variant="ghost" className="ml-auto" icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
          Add Evidence by Hand
        </Button>
      </div>
      {entries.map((entry, i) => (
        <div key={entry.id} className="flex flex-col gap-1.5 rounded-lg border border-line p-3">
          <div className="flex items-center gap-2 text-[11px] text-muted">
            <span className="flex-1">Added {fmtDate(entry.added_at)}</span>
            <Button size="xs" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(entry)} aria-label={`Edit entry ${i + 1}`} title="Edit" />
            <Button size="xs" variant="ghost" icon={<Trash className="size-3.5" />} onClick={() => void remove(entry)} aria-label={`Delete entry ${i + 1}`} title="Delete" />
          </div>
          {FIELDS.filter((f) => entry[f.key].trim()).map((f) => (
            <div key={f.key} className="flex flex-col gap-1">
              <div className="text-[11px] font-medium text-muted">{f.label}</div>
              <TextBlock text={entry[f.key]} maxHeight={220} />
            </div>
          ))}
        </div>
      ))}
      <ManualDialog findingId={finding.id} entry={editing} onClose={() => setEditing(null)} />
    </section>
  )
}

const fieldsOf = (entry: ManualEvidence | 'new' | null): ManualFields =>
  entry && entry !== 'new' ? { input: entry.input, output: entry.output, comment: entry.comment } : { input: '', output: '', comment: '' }

function ManualDialog({ findingId, entry, onClose }: { findingId: string; entry: ManualEvidence | 'new' | null; onClose: () => void }) {
  const changed = useChanged()
  const { toast } = useFeedback()
  const open = entry !== null
  const [form, setForm] = useState(() => fieldsOf(entry))
  const [opened, setOpened] = useState(form)
  useResetOnOpen(open, () => {
    setForm(fieldsOf(entry))
    setOpened(fieldsOf(entry))
  })
  const dirty = open && FIELDS.some((f) => form[f.key] !== opened[f.key])
  const onOpenChange = (v: boolean) => !v && onClose()
  const requestClose = useGuardedClose(onOpenChange, dirty)
  const [saving, setSaving] = useState(false)
  const save = async () => {
    setSaving(true)
    try {
      if (entry === 'new') await api.findings.addManual(findingId, form)
      else if (entry) await api.findings.editManual(findingId, entry.id, form)
      await changed()
      onClose()
    } catch (e) {
      toast(`Could not save the evidence: ${errorMessage(e)}`, 'err')
    } finally {
      setSaving(false)
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      wide
      title={entry === 'new' ? 'Add Evidence by Hand' : 'Edit Evidence'}
      description="For what you did outside Vaelqairn. The report prints it as written, so remove secrets its reader must not see."
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={!FIELDS.some((f) => form[f.key].trim())} loading={saving} onClick={() => void save()}>
            Save
          </Button>
        </>
      }
    >
      <fieldset disabled={saving} className="flex min-w-0 flex-col gap-3">
        {FIELDS.map((f) => (
          <Field key={f.key} label={f.label}>
            <Textarea rows={f.key === 'comment' ? 2 : 6} value={form[f.key]} placeholder={f.placeholder} className={f.key === 'comment' ? undefined : 'font-mono text-xs'} onChange={(e) => setForm((v) => ({ ...v, [f.key]: e.target.value }))} />
          </Field>
        ))}
      </fieldset>
    </Dialog>
  )
}
