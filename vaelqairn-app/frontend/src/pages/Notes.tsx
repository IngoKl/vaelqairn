import { useQueryClient } from '@tanstack/react-query'
import { FileText, NotebookPen, Pencil, Pin, PinOff, Plus, Search, Trash } from 'lucide-react'
import { useCallback, useEffect, useEffectEvent, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { api } from '../api/client'
import { invalidateNotes, useNotes } from '../api/hooks'
import type { Note } from '../api/types'
import { useStaleSave } from '../components/overwrite'
import { Crumbs, Page } from '../components/Layout'
import { Markdown } from '../components/markdown'
import { NoteDialog, NoteForm, NoteLinkChips, NotePreview, type NoteDraft } from '../components/notes'
import { useCurrentProject } from '../components/projectScope'
import { Badge, Button, Card, Checkbox, EmptyState, ErrorBox, focusRing, Input, Loading, Select, useFeedback, useLeaveGuard } from '../components/ui'
import { filterNotes, NOTE_FILTERS, NOTE_SORTS, sortNotes, type NoteFilter, type NoteSort } from '../lib/notes'
import { projectPath } from '../lib/paths'
import { cn, errorMessage, fmtDate, fmtRelative } from '../lib/utils'

/** The project notebook: every note, searchable and sortable, with a reading and editing pane. */
export function NotesPage() {
  const project = useCurrentProject()
  const { data: notes, isLoading, isFetching, error } = useNotes({ project_id: project.id })
  const [sp, setSp] = useSearchParams()
  const [query, setQuery] = useState(sp.get('q') ?? '')
  // Unknown values (an edited or outdated link) fall back to the defaults instead of breaking the list.
  const filter: NoteFilter = NOTE_FILTERS.find((f) => f.id === sp.get('filter'))?.id ?? 'all'
  const sort: NoteSort = NOTE_SORTS.find((s) => s.id === sp.get('sort'))?.id ?? 'updated'
  const target = sp.get('target') ?? ''
  const [creating, setCreating] = useState(false)
  // Whether the open note has unsaved edits: a new note is then not opened over it.
  const unsaved = useRef(false)
  const setUnsaved = useCallback((v: boolean) => {
    unsaved.current = v
  }, [])
  const setParam = (k: string, v: string | null) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (v) next.set(k, v)
        else next.delete(k)
        return next
      },
      { replace: true },
    )
  const shown = useMemo(() => sortNotes(filterNotes(notes ?? [], query, filter), sort).filter((n) => !target || n.target_name === target), [notes, query, filter, sort, target])
  const targetNames = [...new Set((notes ?? []).map((n) => n.target_name).filter((n): n is string => !!n))].sort()
  const selectedId = sp.get('id')
  const selected = (notes ?? []).find((n) => n.id === selectedId) ?? null
  // Without a choice (or after deleting one), open the first note in the list.
  // Searching or filtering doesn't move the selection: the list as shown is read, not watched.
  const openFirst = useEffectEvent(() => {
    if (shown.length) setParam('id', shown[0].id)
  })
  useEffect(() => {
    // An unknown id may be a note just added: wait for the list that is being fetched.
    if (!notes || (selectedId && (isFetching || notes.some((n) => n.id === selectedId)))) return
    openFirst()
  }, [notes, selectedId, isFetching])
  const applyQuery = useEffectEvent((q: string) => setParam('q', q || null))
  useEffect(() => {
    const t = setTimeout(() => applyQuery(query.trim()), 250)
    return () => clearTimeout(t)
  }, [query])

  return (
    <Page
      wide
      title="Notes"
      docTitle={`Notes · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Notes' }]} />}
      subtitle="The project's notebook: observations, hypotheses and to-dos in Markdown. Add one from any run, result or finding to link it; notes marked In Report are printed in the report."
      actions={
        <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
          New Note
        </Button>
      }
    >
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      {notes?.length === 0 && (
        <EmptyState
          icon={<NotebookPen className="size-8" />}
          title="No Notes in This Project Yet"
          action={
            <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
              New Note
            </Button>
          }
        >
          Keep your observations next to the evidence. <strong>Add Note</strong> on a run, an open result or a finding links the note to it; a note marked <strong>In Report</strong> is printed in the project report.
        </EmptyState>
      )}
      {notes && notes.length > 0 && (
        <div className="grid gap-4 lg:grid-cols-[minmax(280px,380px)_minmax(0,1fr)]">
          <div className="flex min-w-0 flex-col gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
              <Input className="pl-8" placeholder="Search notes…" aria-label="Search notes" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            <div className="flex gap-2">
              <Select aria-label="Show" value={filter} onChange={(e) => setParam('filter', e.target.value === 'all' ? null : e.target.value)}>
                {NOTE_FILTERS.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label}
                  </option>
                ))}
              </Select>
              <Select aria-label="Sort by" value={sort} onChange={(e) => setParam('sort', e.target.value === 'updated' ? null : e.target.value)}>
                {NOTE_SORTS.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </Select>
            </div>
            {(targetNames.length > 1 || target) && (
              <Select aria-label="Target" value={target} onChange={(e) => setParam('target', e.target.value || null)}>
                <option value="">Any Target</option>
                {targetNames.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </Select>
            )}
            <p className="text-xs text-muted" aria-live="polite">
              {shown.length === notes.length ? `${notes.length} note${notes.length === 1 ? '' : 's'}` : `${shown.length} of ${notes.length} notes`} · {notes.filter((n) => n.in_report).length} in the report
            </p>
            <ul className="flex flex-col overflow-hidden rounded-lg border border-line bg-surface lg:max-h-[calc(100vh-280px)] lg:overflow-y-auto" aria-label="Notes">
              {shown.map((n) => (
                <li key={n.id} className="border-b border-line last:border-0">
                  <button
                    type="button"
                    onClick={() => n.id !== selectedId && setParam('id', n.id)}
                    aria-current={n.id === selected?.id ? 'true' : undefined}
                    className={cn('flex w-full flex-col gap-0.5 px-3 py-2.5 text-left hover:bg-surface-2', focusRing, n.id === selected?.id && 'bg-accent-soft hover:bg-accent-soft')}
                  >
                    <span className="flex items-center gap-1.5">
                      {n.pinned && <Pin className="size-3 shrink-0 text-accent" aria-label="Pinned" />}
                      <span className="min-w-0 flex-1 truncate text-[13px] font-medium">{n.title}</span>
                      {n.in_report && (
                        <Badge tone="accent" className="shrink-0">
                          In Report
                        </Badge>
                      )}
                    </span>
                    <NotePreview note={n} max={160} />
                    <span className={cn('flex flex-wrap items-center gap-1.5 text-[11px]', n.id === selected?.id ? 'text-muted' : 'text-faint')}>
                      <NoteLinkChips note={n} />
                      {targetNames.length > 1 && n.target_name && !n.run_name?.includes(n.target_name) && <span>{n.target_name}</span>}
                      <span title={fmtDate(n.updated_at)}>{fmtRelative(sort === 'created' || sort === 'oldest' ? n.created_at : n.updated_at)}</span>
                    </span>
                  </button>
                </li>
              ))}
              {shown.length === 0 && (
                <li className="px-3 py-4 text-[13px] text-muted">
                  No note matches.{' '}
                  <button
                    type="button"
                    className="text-accent hover:underline"
                    onClick={() => {
                      setQuery('')
                      // One update: a second one would start from the parameters of this render and restore the first.
                      setSp(
                        (prev) => {
                          const next = new URLSearchParams(prev)
                          next.delete('filter')
                          next.delete('target')
                          return next
                        },
                        { replace: true },
                      )
                    }}
                  >
                    Clear Search
                  </button>
                </li>
              )}
            </ul>
          </div>
          <div className="min-w-0">{selected ? <NoteReader key={selected.id} note={selected} onDeleted={() => setParam('id', null)} onUnsavedChange={setUnsaved} /> : <p className="p-4 text-[13px] text-muted">Pick a note on the left.</p>}</div>
        </div>
      )}
      <NoteDialog
        open={creating}
        onOpenChange={setCreating}
        projectId={project.id}
        onSaved={(n) => {
          // The new note opens, unless the note being edited has unsaved changes: opening another one would drop them unasked.
          if (!unsaved.current) setParam('id', n.id)
        }}
      />
    </Page>
  )
}

/** One note: rendered Markdown, its links and flags; Edit switches to the form in place. */
function NoteReader({ note, onDeleted, onUnsavedChange }: { note: Note; onDeleted: () => void; onUnsavedChange: (unsaved: boolean) => void }) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<NoteDraft>({ title: note.title, body: note.body, pinned: note.pinned, in_report: note.in_report })
  const [saving, setSaving] = useState(false)
  const [openedAt, setOpenedAt] = useState(note.updated_at)
  const staleSave = useStaleSave()
  const loadNewer = async () => {
    const newer = (await api.notes.list({ project_id: note.project_id })).find((n) => n.id === note.id)
    invalidateNotes(qc)
    if (!newer) return
    setDraft({ title: newer.title, body: newer.body, pinned: newer.pinned, in_report: newer.in_report })
    setOpenedAt(newer.updated_at)
  }
  // ``expected``: given for the editor's text, not for the pin and report switches.
  const patch = async (body: Partial<NoteDraft>, expected?: string) => {
    try {
      const saved = await staleSave((at) => api.notes.patch(note.id, { ...body, expected_updated_at: at }), expected, { what: 'note', loadNewer })
      if (!saved) return false
      invalidateNotes(qc)
      return true
    } catch (e) {
      toast(`Could not save the note: ${errorMessage(e)}`, 'err')
      return false
    }
  }
  const startEdit = () => {
    setDraft({ title: note.title, body: note.body, pinned: note.pinned, in_report: note.in_report })
    setOpenedAt(note.updated_at)
    setEditing(true)
  }
  const save = async () => {
    if (saving || (!draft.title.trim() && !draft.body.trim())) return
    setSaving(true)
    if (await patch(draft, openedAt)) {
      setEditing(false)
      toast('Note saved', 'ok')
    }
    setSaving(false)
  }
  const dirty = draft.title !== note.title || draft.body !== note.body || draft.pinned !== note.pinned || draft.in_report !== note.in_report
  const unsaved = editing && dirty
  useLeaveGuard(unsaved, { body: 'The note you are editing has unsaved changes.' }, false, 'id')
  useEffect(() => {
    onUnsavedChange(unsaved)
    return () => onUnsavedChange(false)
  }, [unsaved, onUnsavedChange])
  const cancel = async () => {
    if (dirty && !(await confirm({ title: 'Discard Your Changes?', confirmLabel: 'Discard', danger: true }))) return
    setEditing(false)
  }
  const remove = async () => {
    if (!(await confirm({ title: 'Delete This Note?', body: `“${note.title}” is deleted permanently.`, confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.notes.remove(note.id)
      invalidateNotes(qc)
      onDeleted()
    } catch (e) {
      toast(`Could not delete the note: ${errorMessage(e)}`, 'err')
    }
  }

  if (editing) {
    return (
      <Card
        title="Edit Note"
        actions={
          <>
            <Button size="sm" onClick={cancel}>
              Cancel
            </Button>
            <Button size="sm" variant="primary" loading={saving} disabled={!draft.title.trim() && !draft.body.trim()} onClick={save}>
              Save
            </Button>
          </>
        }
      >
        <NoteForm value={draft} onChange={setDraft} onSubmit={save} saving={saving} autoFocus="body" />
      </Card>
    )
  }
  return (
    <Card
      title={
        <span className="flex min-w-0 items-center gap-1.5 text-[15px]" title={note.title}>
          {note.pinned && <Pin className="size-3.5 shrink-0 text-accent" aria-label="Pinned" />}
          <span className="truncate">{note.title}</span>
        </span>
      }
      subtitle={`Created ${fmtDate(note.created_at)}${note.updated_at !== note.created_at ? ` · updated ${fmtRelative(note.updated_at)}` : ''}`}
      actions={
        <>
          <Button size="sm" variant="ghost" icon={note.pinned ? <PinOff className="size-3.5" /> : <Pin className="size-3.5" />} onClick={() => patch({ pinned: !note.pinned })} title={note.pinned ? 'Unpin' : 'Pin to the top of the list (and of the report)'} aria-label={note.pinned ? 'Unpin' : 'Pin'}>
            <span className="max-sm:hidden">{note.pinned ? 'Unpin' : 'Pin'}</span>
          </Button>
          <Button size="sm" icon={<Pencil className="size-3.5" />} onClick={startEdit} aria-label="Edit">
            <span className="max-sm:hidden">Edit</span>
          </Button>
          <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} onClick={remove} aria-label="Delete note" title="Delete note" />
        </>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Checkbox checked={note.in_report} onChange={(v) => patch({ in_report: v })} label={<span className="flex items-center gap-1 text-xs"><FileText className="size-3" /> In Report</span>} />
        <NoteLinkChips note={note} />
      </div>
      {note.body.trim() ? (
        <div className="text-[13.5px] leading-relaxed" onDoubleClick={startEdit}>
          <Markdown text={note.body} />
        </div>
      ) : (
        <p className="text-[13px] text-muted">
          No text yet.{' '}
          <button type="button" className="text-accent hover:underline" onClick={startEdit}>
            Write Something
          </button>
        </p>
      )}
    </Card>
  )
}
