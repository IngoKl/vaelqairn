import { useQueryClient } from '@tanstack/react-query'
import { Download, Trash, Upload } from 'lucide-react'
import { useRef, useState, type ChangeEvent } from 'react'
import { api } from '../api/client'
import { keys, useAssessmentSets, useDownload } from '../api/hooks'
import type { ResolvedAssessmentSet } from '../api/types'
import { useResetOnOpen } from '../lib/useOnChange'
import { errorMessage, plural } from '../lib/utils'
import { Button, Dialog, Field, Input, Select, useFeedback } from './ui'

/** A set as loaded into the assessment dialog; ``key`` changes when it is loaded anew. */
export type LoadedSet = ResolvedAssessmentSet & { id: string; key: number }

/** Save the settings of these runs as a named set. */
export function SaveAssessmentSetDialog({ runIds, open, onOpenChange }: { runIds: string[]; open: boolean; onOpenChange: (v: boolean) => void }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [notes, setNotes] = useState<string[] | null>(null)
  useResetOnOpen(open, () => {
    setName('')
    setNotes(null)
  })
  const value = name.trim()
  const save = async () => {
    if (!value) return
    setBusy(true)
    try {
      const saved = await api.assessmentSets.fromRuns(value, runIds)
      void qc.invalidateQueries({ queryKey: keys.assessmentSets })
      toast(`Saved “${saved.name}” (${plural(saved.modules.length, 'module')}). To run it, open New Run and choose Assessment (Several Modules).`, 'ok')
      // What was left out stays on screen until read.
      if (saved.notes.length) setNotes(saved.notes)
      else onOpenChange(false)
    } catch (e) {
      toast(`Could not save the set: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Save as Assessment Set"
      description="Keeps the modules of the selected runs and their settings, to run again against another target. The target itself is not saved."
      footer={
        notes ? (
          <Button variant="primary" onClick={() => onOpenChange(false)}>
            Done
          </Button>
        ) : (
          <>
            <Button onClick={() => onOpenChange(false)}>Cancel</Button>
            <Button variant="primary" disabled={!value} loading={busy} onClick={() => void save()}>
              Save Set
            </Button>
          </>
        )
      }
    >
      {notes ? (
        <Notes notes={notes} />
      ) : (
        <Field label="Name" help="A set of the same name is replaced.">
          <Input autoFocus value={name} maxLength={200} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void save()} />
        </Field>
      )}
    </Dialog>
  )
}

function Notes({ notes }: { notes: string[] }) {
  return (
    <ul className="list-disc pl-5 text-xs text-muted">
      {notes.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  )
}

/** Load, import, export and delete saved sets. With none saved it is one button. */
export function SavedSets({ open, loaded, onLoad }: { open: boolean; loaded: LoadedSet | null; onLoad: (s: LoadedSet | null) => void }) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const { data: sets = [] } = useAssessmentSets(open)
  const download = useDownload()
  const file = useRef<HTMLInputElement>(null)

  const load = async (id: string) => {
    if (!id) {
      onLoad(null)
      return
    }
    try {
      onLoad({ ...(await api.assessmentSets.resolved(id)), id, key: Date.now() })
    } catch (e) {
      toast(`Could not load the set: ${errorMessage(e)}`, 'err')
    }
  }
  const importFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.target
    const chosen = input.files?.[0]
    if (!chosen) return
    try {
      const saved = await api.assessmentSets.import(JSON.parse(await chosen.text()))
      await qc.invalidateQueries({ queryKey: keys.assessmentSets })
      await load(saved.id)
    } catch (e) {
      toast(`Could not import ${chosen.name}: ${errorMessage(e)}`, 'err')
    } finally {
      input.value = '' // the same file can be chosen again
    }
  }
  const remove = async () => {
    if (!loaded) return
    if (!(await confirm({ title: `Delete the Set “${loaded.name}”?`, body: 'Runs started from it are kept.', confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.assessmentSets.remove(loaded.id)
      onLoad(null)
      void qc.invalidateQueries({ queryKey: keys.assessmentSets })
    } catch (e) {
      toast(`Could not delete the set: ${errorMessage(e)}`, 'err')
    }
  }

  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-end gap-2">
        {sets.length > 0 && (
          <Field label="Saved Set" className="min-w-60">
            <Select value={loaded?.id ?? ''} onChange={(e) => void load(e.target.value)}>
              <option value="">— None —</option>
              {sets.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Button size={sets.length ? 'md' : 'sm'} icon={<Upload className="size-3.5" />} onClick={() => file.current?.click()}>
          Import Set
        </Button>
        {loaded && (
          <>
            <Button icon={<Download className="size-3.5" />} onClick={() => void download(api.assessmentSets.exportUrl(loaded.id), 'assessment-set.json')}>
              Export
            </Button>
            <Button icon={<Trash className="size-3.5" />} onClick={() => void remove()}>
              Delete
            </Button>
          </>
        )}
        <input ref={file} type="file" name="assessment-set" accept=".json,application/json" className="hidden" aria-hidden tabIndex={-1} onChange={(e) => void importFile(e)} />
      </div>
      {loaded && <Notes notes={loaded.notes} />}
    </div>
  )
}
