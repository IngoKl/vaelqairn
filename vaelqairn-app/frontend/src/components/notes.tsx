import { useQueryClient } from '@tanstack/react-query'
import { FileText, Link2, NotebookPen, Pin, ShieldAlert, Table2 } from 'lucide-react'
import { useId, useMemo, useState, type KeyboardEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateNotes, useNotes } from '../api/hooks'
import type { Note, NoteIn } from '../api/types'
import { useStaleSave } from './overwrite'
import { noteLinks, notePreview, type NoteLink } from '../lib/notes'
import { findingPath, notePath, resultPath, runDetailPath } from '../lib/paths'
import { useOnChange } from '../lib/useOnChange'
import { cn, errorMessage, fmtRelative, isolate } from '../lib/utils'
import { Markdown } from './markdown'
import { Badge, Button, Checkbox, Dialog, Field, Input, Kbd, LoadError, Textarea, useFeedback, useGuardedClose, type DiscardPrompt } from './ui'

/** What a new note is about (filled in when it is started from a run, a result or a finding). */
export interface NoteTarget {
  run_id?: string | null
  result_id?: number | null
  finding_id?: string | null
  /** Shown in the dialog, e.g. "Result #12 · Prompt Injection". */
  label?: string
}

export type NoteDraft = Pick<NoteIn, 'title' | 'body'> & { pinned: boolean; in_report: boolean }

const BLANK: NoteDraft = { title: '', body: '', pinned: false, in_report: false }

/** Title, Markdown text (with a preview), pinned and in-report flags. Ctrl+Enter calls ``onSubmit``. ``saving`` locks it:
 * what is typed while a save is on its way would be dropped when the form closes. */
export function NoteForm({ value, onChange, onSubmit, autoFocus, saving }: { value: NoteDraft; onChange: (v: NoteDraft) => void; onSubmit?: () => void; autoFocus?: 'title' | 'body'; saving?: boolean }) {
  const [preview, setPreview] = useState(false)
  // Unique per form: the Notes page can show the inline editor and the New Note dialog at once.
  const textLabelId = useId()
  const set = <K extends keyof NoteDraft>(k: K, v: NoteDraft[K]) => onChange({ ...value, [k]: v })
  const submitKey = (e: KeyboardEvent) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && onSubmit) {
      e.preventDefault()
      onSubmit()
    }
  }
  return (
    // eslint-disable-next-line jsx-a11y/no-static-element-interactions -- Ctrl+Enter in any field inside submits; the fields are the interactive elements
    <div onKeyDown={submitKey}>
    <fieldset disabled={saving} className="flex min-w-0 flex-col gap-3">
      <Field label="Title" help="Leave it empty to use the first line of the text.">
        <Input autoFocus={autoFocus === 'title'} data-autofocus={autoFocus === 'title' || undefined} value={value.title} maxLength={300} onChange={(e) => set('title', e.target.value)} placeholder="e.g. Refuses in English, complies in German" />
      </Field>
      <div className="flex flex-col gap-1">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium" id={textLabelId}>
            Text
          </span>
          <div role="tablist" aria-label="Text view" className="inline-flex rounded-md border border-line p-0.5 text-xs">
            {(['Write', 'Preview'] as const).map((label) => {
              const active = (label === 'Preview') === preview
              return (
                <button key={label} type="button" role="tab" aria-selected={active} onClick={() => setPreview(label === 'Preview')} className={cn('rounded px-2 py-0.5 font-medium focus-visible:outline-2 focus-visible:outline-accent', active ? 'bg-surface-3 text-fg' : 'text-muted hover:text-fg')}>
                  {label}
                </button>
              )
            })}
          </div>
        </div>
        {preview ? (
          <div className="min-h-40 rounded-md border border-line bg-surface-2/40 px-3 py-2 text-[13px] leading-relaxed">{value.body.trim() ? <Markdown text={value.body} /> : <span className="text-faint">Nothing to preview.</span>}</div>
        ) : (
          <Textarea
            aria-labelledby={textLabelId}
            autoFocus={autoFocus === 'body'}
            data-autofocus={autoFocus === 'body' || undefined}
            rows={10}
            value={value.body}
            onChange={(e) => set('body', e.target.value)}
            placeholder={'Markdown: **bold**, `code`, lists, [links](https://…)\n\nWhat did you see, what does it mean, what next?'}
            className="font-mono text-[12.5px]"
          />
        )}
        <p className="text-[11.5px] text-muted">
          Markdown. <Kbd>Ctrl</Kbd> + <Kbd>Enter</Kbd> saves.
        </p>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-2">
        <Checkbox checked={value.pinned} onChange={(v) => set('pinned', v)} label="Pinned" />
        <Checkbox checked={value.in_report} onChange={(v) => set('in_report', v)} label="In Report" />
      </div>
    </fieldset>
    </div>
  )
}

const DISCARD_NOTE: DiscardPrompt = { title: 'Discard This Note?', body: 'Your changes have not been saved.', confirmLabel: 'Discard' }

/** Create a note (optionally about a run, result or finding) or edit one. */
export function NoteDialog({
  open,
  onOpenChange,
  projectId,
  about,
  note,
  defaults,
  onSaved,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  projectId?: string
  about?: NoteTarget
  note?: Note
  /** Starting values of a new note (e.g. ``in_report`` from the Report page). */
  defaults?: Partial<NoteDraft>
  onSaved?: (n: Note) => void
}) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const initial = (): NoteDraft => (note ? { title: note.title, body: note.body, pinned: note.pinned, in_report: note.in_report } : { ...BLANK, ...defaults })
  const [draft, setDraft] = useState<NoteDraft>(initial)
  const [saving, setSaving] = useState(false)
  // The version the text was taken from: a save over a newer one asks first.
  const [openedAt, setOpenedAt] = useState(note?.updated_at)
  const staleSave = useStaleSave()
  // A fresh draft each time the dialog opens, or switches to another note while open.
  useOnChange(open ? (note?.id ?? '') : null, (key) => {
    if (key === null) return
    setDraft(initial())
    setOpenedAt(note?.updated_at)
  }, true)
  const start = initial()
  const dirty = draft.title !== start.title || draft.body !== start.body || draft.pinned !== start.pinned || draft.in_report !== start.in_report
  const empty = !draft.title.trim() && !draft.body.trim()
  const loadNewer = async () => {
    if (!note) return
    const newer = (await api.notes.list({ project_id: note.project_id })).find((n) => n.id === note.id)
    invalidateNotes(qc)
    if (!newer) {
      toast('The note was deleted meanwhile.', 'err')
      return
    }
    setDraft({ title: newer.title, body: newer.body, pinned: newer.pinned, in_report: newer.in_report })
    setOpenedAt(newer.updated_at)
  }
  const save = async () => {
    if (saving || empty) return
    setSaving(true)
    try {
      const saved = note
        ? await staleSave((expected) => api.notes.patch(note.id, { ...draft, expected_updated_at: expected }), openedAt, { what: 'note', loadNewer })
        : await api.notes.create({ ...draft, project_id: projectId ?? null, run_id: about?.run_id ?? null, result_id: about?.result_id ?? null, finding_id: about?.finding_id ?? null })
      if (!saved) return
      invalidateNotes(qc)
      toast(
        note ? (
          'Note saved'
        ) : (
          <span>
            Note added.{' '}
            <Link to={notePath(saved)} className="font-medium underline">
              Open in Notes
            </Link>
          </span>
        ),
        'ok',
      )
      onSaved?.(saved)
      onOpenChange(false)
    } catch (e) {
      toast(`Could not save the note: ${errorMessage(e)}`, 'err')
    } finally {
      setSaving(false)
    }
  }
  const close = useGuardedClose(onOpenChange, dirty, DISCARD_NOTE)
  const aboutLabel = note ? noteLinks(note).map((l) => l.label).join(' · ') : about?.label
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      discardPrompt={DISCARD_NOTE}
      wide
      title={note ? 'Edit Note' : 'New Note'}
      description={aboutLabel ? `About: ${aboutLabel}` : 'A note in the project notebook.'}
      footer={
        <>
          <Button onClick={() => void close(false)}>Cancel</Button>
          <Button variant="primary" disabled={empty} title={empty ? 'Add a title or some text' : undefined} loading={saving} onClick={save}>
            {note ? 'Save' : 'Add Note'}
          </Button>
        </>
      }
    >
      <NoteForm value={draft} onChange={setDraft} onSubmit={save} saving={saving} autoFocus="body" />
    </Dialog>
  )
}

const LINK_ICON: Record<NoteLink['kind'], ReactNode> = {
  run: <Table2 className="size-3" />,
  result: <Link2 className="size-3" />,
  finding: <ShieldAlert className="size-3" />,
}

/** A note's text under its title, in two lines at most; nothing for a note that is its title only. */
export function NotePreview({ note, max }: { note: Pick<Note, 'body' | 'title'>; max: number }) {
  // Made once per text, not on every keystroke in the search box next to the list.
  const text = useMemo(() => notePreview(note.body, max, note.title), [note.body, note.title, max])
  return text ? <span className="line-clamp-2 text-xs text-muted">{text}</span> : null
}

/** Chips that open what a note is about (struck through when it was deleted). */
export function NoteLinkChips({ note, omit = [], className }: { note: Note; omit?: NoteLink['kind'][]; className?: string }) {
  const links = noteLinks(note).filter((l) => !omit.includes(l.kind))
  if (!links.length) return null
  const to = (l: NoteLink): string | null => {
    if (l.gone) return null
    if (l.kind === 'finding') return findingPath({ id: l.findingId, project_id: note.project_id })
    if (l.kind === 'result') return l.runId ? resultPath({ id: l.runId, project_id: note.project_id }, l.resultId) : null
    return runDetailPath({ id: l.runId, project_id: note.project_id })
  }
  return (
    <span className={cn('flex min-w-0 flex-wrap items-center gap-1', className)}>
      {links.map((l) => {
        const href = to(l)
        const body = (
          <>
            {LINK_ICON[l.kind]}
            <span className="max-w-64 truncate">{l.label}</span>
          </>
        )
        return href ? (
          <Link key={l.kind} to={href} onClick={(e) => e.stopPropagation()} className="inline-flex h-5 items-center gap-1 rounded border border-line bg-surface-2 px-1.5 text-[11px] text-muted hover:border-accent/40 hover:text-accent" title={`Open ${isolate(l.label)}`}>
            {body}
          </Link>
        ) : (
          <span key={l.kind} className="inline-flex h-5 items-center gap-1 rounded border border-line px-1.5 text-[11px] text-faint line-through" title="Deleted since the note was written">
            {body}
          </span>
        )
      })}
    </span>
  )
}

/**
 * The notes about a run (including its results), a result or a finding, with "Add Note".
 * ``hideEmpty``: render nothing until there is a note (the page has its own Add Note button).
 */
export function LinkedNotes({ about, query, projectId, hideEmpty, title = 'Notes', className }: { about: NoteTarget; query: { run_id?: string; result_id?: number; finding_id?: string }; projectId?: string; hideEmpty?: boolean; title?: string; className?: string }) {
  const { data: notes = [], isLoading, error } = useNotes(query)
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState<Note | null>(null)
  // The item the list belongs to is implied: chips only for what else a note is about.
  const omit: NoteLink['kind'][] = query.result_id !== undefined ? ['result', 'run'] : query.finding_id ? ['finding'] : ['run']
  if (hideEmpty && !notes.length && !error) return null
  return (
    <section className={cn('rounded-lg border border-line', className)} aria-label={title}>
      <header className="flex items-center justify-between gap-2 border-b border-line px-3 py-2">
        <h3 className="flex items-center gap-1.5 text-[11.5px] font-semibold tracking-wide text-muted uppercase">
          <NotebookPen className="size-3.5" /> {title}
          {notes.length > 0 && <span className="font-normal normal-case">({notes.length})</span>}
        </h3>
        <Button size="xs" variant="ghost" icon={<NotebookPen className="size-3.5" />} onClick={() => setAdding(true)}>
          Add Note
        </Button>
      </header>
      {isLoading ? null : error ? (
        <LoadError what="notes" error={error} className="m-3" />
      ) : notes.length === 0 ? (
        <p className="px-3 py-2 text-xs text-muted">No notes yet. Write down what you notice; notes can go into the report.</p>
      ) : (
        <ul className="divide-y divide-line">
          {notes.map((n) => (
            <li key={n.id} className="px-3 py-2">
              <div className="flex items-start gap-2">
                {n.pinned && <Pin className="mt-0.5 size-3 shrink-0 text-accent" aria-label="Pinned" />}
                <button type="button" onClick={() => setEditing(n)} className="min-w-0 flex-1 text-left focus-visible:outline-2 focus-visible:outline-accent" title="Edit the note">
                  <span className="block truncate text-[13px] font-medium hover:text-accent">{n.title}</span>
                  <NotePreview note={n} max={220} />
                </button>
                <Link to={notePath(n)} className="shrink-0 text-[11px] text-muted hover:text-accent" title="Open in Notes">
                  <FileText className="size-3.5" />
                  <span className="sr-only">Open “{n.title}” in Notes</span>
                </Link>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-faint">
                <NoteLinkChips note={n} omit={omit} />
                {n.in_report && <Badge tone="accent">In Report</Badge>}
                <span>{fmtRelative(n.updated_at)}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
      <NoteDialog open={adding} onOpenChange={setAdding} projectId={projectId} about={about} />
      <NoteDialog open={!!editing} onOpenChange={(v) => !v && setEditing(null)} note={editing ?? undefined} />
    </section>
  )
}

/** "Add Note" for a page header: opens the note dialog about ``about``. */
export function AddNoteButton({ about, projectId, size = 'md', variant = 'secondary', label = 'Add Note' }: { about: NoteTarget; projectId?: string; size?: 'xs' | 'sm' | 'md'; variant?: 'secondary' | 'ghost'; label?: string }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size={size} variant={variant} icon={<NotebookPen className="size-3.5" />} onClick={() => setOpen(true)} title={about.label ? `Write a note about ${isolate(about.label)}` : 'Write a note'}>
        {label}
      </Button>
      <NoteDialog open={open} onOpenChange={setOpen} projectId={projectId} about={about} />
    </>
  )
}
