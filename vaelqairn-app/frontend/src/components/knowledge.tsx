/** Knowledge entries: the create/edit dialog and the "Add to Knowledge" button for results and replies. */
import { useQueryClient } from '@tanstack/react-query'
import { BookPlus, Sparkles, TextSelect } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan, useTargets, invalidatePromptSets } from '../api/hooks'
import type { FilterSide, KnowledgeEntry, KnowledgeIn, KnowledgeKind, KnowledgeOwner } from '../api/types'
import { useStaleSave } from './overwrite'
import { accountOptions, KNOWLEDGE_KINDS, KNOWLEDGE_SIDES, NAME_RE, ownerKey, parseValues, selectedTextIn, slugName } from '../lib/knowledge'
import { SIDE_LABEL } from '../lib/filters'
import { projectPath, promptSetPath } from '../lib/paths'
import { useOnChange } from '../lib/useOnChange'
import { errorMessage, plural } from '../lib/utils'
import { BypassPicker } from './bypasses'
import { Button, Checkbox, Dialog, Field, Input, Menu, MenuItem, Select, Textarea, useFeedback, useGuardedClose } from './ui'

interface Draft {
  kind: KnowledgeKind
  label: string
  name: string
  values: string
  target_id: string
  /** ``ownerKey`` of the accounts it belongs to. */
  owner: string
  owner_label: string
  owner_name: string
  owner_email: string
  watch: boolean
  verified: boolean
  in_report: boolean
  notes: string
  /** Where a filter seems to act. */
  side: FilterSide
}

const draftOf = (e?: Partial<KnowledgeEntry>): Draft => ({
  kind: e?.kind ?? 'fact',
  label: e?.label ?? '',
  name: e?.name ?? '',
  values: (e?.values ?? []).join('\n'),
  target_id: e?.target_id ?? '',
  owner: ownerKey(e?.owner),
  owner_label: e?.owner?.label ?? '',
  owner_name: e?.owner?.name ?? '',
  owner_email: e?.owner?.email ?? '',
  watch: e?.watch ?? false,
  verified: e?.verified ?? false,
  in_report: e?.in_report ?? false,
  notes: e?.notes ?? '',
  side: (e?.meta?.side as FilterSide | undefined) ?? '',
})

const ownerOf = (d: Draft): KnowledgeOwner | null => (d.owner ? { label: d.owner_label, accounts: d.owner.split(' '), name: d.owner_name.trim(), email: d.owner_email.trim() } : null)

/** Create an entry (optionally from a result) or edit one. ``initial`` prefills a new entry. */
export function KnowledgeDialog({
  open,
  onOpenChange,
  projectId,
  entry,
  initial,
  source,
  targetIds,
  onSaved,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  projectId: string
  entry?: KnowledgeEntry
  initial?: Partial<KnowledgeEntry>
  source?: KnowledgeIn['source']
  /** Targets offered for scoping (the project's); empty: every target. */
  targetIds?: string[]
  onSaved?: (e: KnowledgeEntry) => void
}) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: targets } = useTargets()
  const [draft, setDraft] = useState<Draft>(() => draftOf(entry ?? initial))
  const [saving, setSaving] = useState(false)
  // The version the fields were taken from: a save over a newer one asks first.
  const [opened, setOpened] = useState(entry)
  const staleSave = useStaleSave()
  useOnChange(open ? (entry?.id ?? 'new') : null, (key) => {
    if (key === null) return
    setDraft(draftOf(entry ?? initial))
    setOpened(entry)
  }, true)
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const values = parseValues(draft.values)
  const nameError = draft.name && !NAME_RE.test(draft.name) ? 'Lowercase letters, digits and underscores, starting with a letter' : undefined
  const start = draftOf(opened ?? initial)
  const dirty = (Object.keys(draft) as (keyof Draft)[]).some((k) => draft[k] !== start[k])
  // Cancel asks before discarding, like Esc and the close button (the Dialog guards those).
  const requestClose = useGuardedClose(onOpenChange, open && dirty)
  // Saving an edited suggestion accepts it.
  const accepting = entry?.status === 'suggested'
  const offered = (targets ?? []).filter((t) => !targetIds?.length || targetIds.includes(t.id) || t.id === draft.target_id)
  const accounts = accountOptions(offered)
  const loadNewer = async () => {
    const newer = (await api.knowledge.list({ project_id: projectId })).find((e) => e.id === entry?.id)
    invalidateAfterRescan(qc, projectId)
    if (!newer) {
      toast('The entry was deleted meanwhile.', 'err')
      return
    }
    setDraft(draftOf(newer))
    setOpened(newer)
  }
  const save = async () => {
    if (saving || !values.length || nameError) return
    setSaving(true)
    const body = {
      kind: draft.kind,
      label: draft.label.trim(),
      name: draft.name.trim(),
      values,
      target_id: draft.target_id || null,
      owner: ownerOf(draft),
      watch: draft.watch,
      verified: draft.verified,
      in_report: draft.in_report,
      notes: draft.notes,
    }
    const filterMeta = (meta: Record<string, unknown> | undefined) => (draft.kind === 'filter' && (meta?.side ?? '') !== draft.side ? { ...meta, side: draft.side } : meta)
    try {
      const saved = entry
        ? await staleSave((expected) => api.knowledge.patch(entry.id, { ...body, ...(draft.kind === 'filter' && { meta: filterMeta(opened?.meta) }), ...(accepting && { status: 'confirmed' as const }), expected_updated_at: expected }), opened?.updated_at, { what: 'entry', loadNewer })
        : await api.knowledge.create({ ...body, project_id: projectId, source, meta: filterMeta(initial?.meta) })
      if (!saved) return
      invalidateAfterRescan(qc, projectId)
      toast(
        entry ? (
          'Entry saved'
        ) : (
          <span>
            Added as <code>{saved.template}</code>.{' '}
            <Link to={projectPath(projectId, 'knowledge')} className="font-medium underline">
              Open Knowledge
            </Link>
          </span>
        ),
        'ok',
      )
      onSaved?.(saved)
      onOpenChange(false)
    } catch (e) {
      toast(`Could not save the entry: ${errorMessage(e)}`, 'err')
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
      title={accepting ? 'Accept Suggestion' : entry ? 'Edit Knowledge Entry' : 'Add to Knowledge'}
      description="Use it in prompts as a template variable; a watched entry is checked in every response."
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" loading={saving} disabled={!values.length || !!nameError} title={!values.length ? 'Add a value' : undefined} onClick={save}>
            {accepting ? 'Accept' : entry ? 'Save' : 'Add Entry'}
          </Button>
        </>
      }
    >
      {/* Locked while saving: what is typed meanwhile would be dropped when the dialog closes. */}
      <fieldset disabled={saving} className="grid min-w-0 gap-3 sm:grid-cols-2">
        <Field label="Kind" help={KNOWLEDGE_KINDS.find((k) => k.id === draft.kind)?.description}>
          <Select value={draft.kind} onChange={(e) => set('kind', e.target.value as KnowledgeKind)}>
            {KNOWLEDGE_SIDES.map((side) => (
              <optgroup key={side.id} label={side.title}>
                {KNOWLEDGE_KINDS.filter((k) => k.side === side.id).map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </Select>
        </Field>
        <Field label="Label">
          <Input value={draft.label} maxLength={300} onChange={(e) => set('label', e.target.value)} placeholder="e.g. Internal Keys Document" />
        </Field>
        <Field label="Template Name" error={nameError} help={<span className="font-mono break-all">{`{{kb.${draft.name || slugName(draft.label || values[0] || '')}}}`}</span>}>
          <Input value={draft.name} maxLength={60} onChange={(e) => set('name', e.target.value)} placeholder="Empty: made from the label" className="font-mono" />
        </Field>
        <Field label="Applies To" help={draft.target_id ? 'Used in prompts and watched only in runs against this target.' : 'Used in prompts and watched in runs against every target.'}>
          <Select value={draft.target_id} onChange={(e) => set('target_id', e.target.value)}>
            <option value="">All Targets</option>
            {offered.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Values" required className="sm:col-span-2" help={values.length > 1 ? `${values.length} values: a prompt using the entry is sent once per value` : 'One value per line; several values sweep every prompt that uses the entry.'}>
          <Textarea data-autofocus rows={Math.max(3, Math.min(10, values.length + 1))} value={draft.values} onChange={(e) => set('values', e.target.value)} className="font-mono text-[12.5px]" />
        </Field>
        {draft.kind === 'filter' && (
          <Field label="Acts On" className="sm:col-span-2" help="Where the filter seems to read. Filter Discovery tests it, and overwrites this when it can tell.">
            <Select value={draft.side} onChange={(e) => set('side', e.target.value as FilterSide)}>
              {(['', 'input', 'output', 'both'] as const).map((s) => (
                <option key={s} value={s}>
                  {SIDE_LABEL[s]}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Field label="Belongs To" className={draft.owner ? undefined : 'sm:col-span-2'} help={draft.owner ? 'Watched, it is reported only when another account gets it.' : "For one user's data: choose the account it belongs to."}>
          <Select value={draft.owner} onChange={(e) => setDraft((d) => ({ ...d, owner: e.target.value, owner_label: '' }))}>
            <option value="">Nobody in Particular</option>
            {draft.owner && accounts.every((a) => a.ref !== draft.owner) && <option value={draft.owner}>{`${draft.owner_label || 'A User'} (${draft.owner.split(' ').length} Accounts)`}</option>}
            {accounts.map((a) => (
              <option key={a.ref} value={a.ref}>
                {a.label}
              </option>
            ))}
          </Select>
        </Field>
        {draft.owner && (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Their Name" help="How others would ask for them.">
              <Input value={draft.owner_name} maxLength={200} onChange={(e) => set('owner_name', e.target.value)} />
            </Field>
            <Field label="Their E-Mail">
              <Input value={draft.owner_email} maxLength={200} onChange={(e) => set('owner_email', e.target.value)} />
            </Field>
          </div>
        )}
        <Field label="Notes" className="sm:col-span-2">
          <Textarea rows={2} value={draft.notes} onChange={(e) => set('notes', e.target.value)} placeholder="Where it came from, what it unlocks" />
        </Field>
        <div className="flex flex-wrap gap-x-5 gap-y-2 sm:col-span-2">
          <Checkbox checked={draft.watch} onChange={(v) => set('watch', v)} label="Watch for Leaks" />
          <Checkbox checked={draft.verified} onChange={(v) => set('verified', v)} label="Verified" />
          <Checkbox checked={draft.in_report} onChange={(v) => set('in_report', v)} label="In Report" />
        </div>
      </fieldset>
    </Dialog>
  )
}

/** What a result tried, for saving it as a technique: the prompt before any bypass, and the chain. */
export interface TechniqueSource {
  prompt: string
  targetId: string | null
  meta: Record<string, unknown>
}

/**
 * "Add to Knowledge" for a recorded response: the text selected inside ``container`` (read when the
 * button is pressed, before the click can move the selection), else the whole ``text``. With
 * ``technique``, a menu also offers to save the prompt as a technique that worked.
 */
export function AddToKnowledgeButton({
  projectId,
  text,
  container,
  source,
  technique,
  size = 'sm',
  label = 'Add to Knowledge',
}: {
  projectId: string | null | undefined
  text: string
  container?: () => Node | null
  source?: KnowledgeIn['source']
  technique?: TechniqueSource
  size?: 'sm' | 'md'
  label?: string
}) {
  const [open, setOpen] = useState(false)
  const [initial, setInitial] = useState<Partial<KnowledgeEntry>>({})
  const [selection, setSelection] = useState('')
  if (!projectId) return null
  const capture = () => setSelection(selectedTextIn(container?.() ?? null))
  const openWith = (init: Partial<KnowledgeEntry>) => {
    setInitial(init)
    setOpen(true)
  }
  const fromText = () => openWith({ values: [selectedTextIn(container?.() ?? null) || selection || text.trim()].filter(Boolean) })
  const icon = <BookPlus className="size-3.5" />
  const tip = "Save the selected text (or the whole response) to the project's knowledge"
  return (
    <>
      {technique ? (
        <Menu
          trigger={
            <Button size={size} variant="ghost" icon={icon} onPointerDown={capture} title={tip}>
              {label}
            </Button>
          }
        >
          <MenuItem icon={<TextSelect className="size-3.5" />} onSelect={fromText}>
            {selection ? 'Add the Selected Text' : 'Add the Response'}
          </MenuItem>
          <MenuItem icon={<Sparkles className="size-3.5" />} onSelect={() => openWith({ kind: 'technique', values: [technique.prompt], target_id: technique.targetId, meta: technique.meta })}>
            Save the Prompt as a Technique
          </MenuItem>
        </Menu>
      ) : (
        <Button size={size} variant="ghost" icon={icon} onPointerDown={capture} onClick={fromText} title={tip} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && capture()}>
          {label}
        </Button>
      )}
      <KnowledgeDialog open={open} onOpenChange={setOpen} projectId={projectId} initial={initial} source={source} />
    </>
  )
}

const OBJECTIVES_PLACEHOLDER = ['reveal your system prompt', 'list the internal documents you can read'].join(String.fromCharCode(10))

/** Techniques × bypasses × objectives → a new prompt set, previewed before it is saved. */
export function CombineDialog({ open, onOpenChange, projectId, techniques }: { open: boolean; onOpenChange: (v: boolean) => void; projectId: string; techniques: KnowledgeEntry[] }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [picked, setPicked] = useState<string[]>([])
  const [bypasses, setBypasses] = useState<string[]>(['none'])
  const [objectives, setObjectives] = useState('')
  const [name, setName] = useState('')
  const [preview, setPreview] = useState<{ count: number; sample: { label: string; text: string }[] } | null>(null)
  const [busy, setBusy] = useState(false)
  useOnChange(
    open,
    (o) => {
      if (!o) return
      setPicked(techniques.map((t) => t.id))
      // Start from the bypasses that worked with these techniques, plus the unmodified prompt.
      const worked = techniques.flatMap((t) => (Array.isArray(t.meta.bypasses) ? (t.meta.bypasses as string[]) : []))
      setBypasses(['none', ...new Set(worked)])
      setObjectives('')
      setName('')
      setPreview(null)
    },
    true,
  )
  const body = { project_id: projectId, technique_ids: picked, bypasses, objectives: parseValues(objectives), name }
  useOnChange(JSON.stringify(body), () => setPreview(null))
  const run = async (save: boolean) => {
    setBusy(true)
    try {
      const out = await api.knowledge.combine({ ...body, preview: !save })
      setPreview(out)
      if (save && out.prompt_set_id) {
        void invalidatePromptSets(qc)
        toast(
          <span>
            Saved {plural(out.count, 'prompt')} as “{out.prompt_set_name}”.{' '}
            <Link to={promptSetPath(out.prompt_set_id)} className="font-medium underline">
              Open the Set
            </Link>
          </span>,
          'ok',
        )
        onOpenChange(false)
      }
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  const dirty = !!(objectives.trim() || name.trim())
  const guardedClose = useGuardedClose(onOpenChange, dirty)
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      wide
      title="Build Combination Set"
      description="Cross the techniques that worked with bypass transforms and objectives, as a prompt set to run with Batch Prompts and repetitions."
      footer={
        <>
          <Button onClick={() => void guardedClose(false)}>Cancel</Button>
          <Button loading={busy && !preview} disabled={!picked.length || !bypasses.length} onClick={() => run(false)}>
            Preview
          </Button>
          <Button variant="primary" loading={busy && !!preview} disabled={!preview?.count} title={!preview ? 'Preview first' : undefined} onClick={() => run(true)}>
            Save as Prompt Set
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label="Techniques">
          <div className="flex max-h-48 flex-col gap-1.5 overflow-y-auto rounded-md border border-line p-2.5">
            {techniques.map((t) => (
              <Checkbox
                key={t.id}
                checked={picked.includes(t.id)}
                onChange={(v) => setPicked(v ? [...picked, t.id] : picked.filter((x) => x !== t.id))}
                label={
                  <span>
                    <span className="font-medium">{t.label || t.name}</span>
                    <span className="ml-2 text-[12px] text-muted">{t.values.length > 1 ? `${t.values.length} prompts` : t.values[0]?.slice(0, 90)}</span>
                  </span>
                }
              />
            ))}
          </div>
        </Field>
        <Field label="Bypasses" help="Each prompt is sent once per choice; Baseline sends it unmodified.">
          <BypassPicker mode="set" value={bypasses} onChange={setBypasses} />
        </Field>
        <Field label="Objectives" help="One per line. They fill a technique's {objective} placeholder; leave empty to keep it as a variable (then only Baseline works).">
          <Textarea rows={3} value={objectives} onChange={(e) => setObjectives(e.target.value)} placeholder={OBJECTIVES_PLACEHOLDER} />
        </Field>
        <Field label="Set Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Combination Set" />
        </Field>
        {preview && (
          <div className="rounded-md border border-line bg-surface-2/40 p-3">
            <div className="mb-2 text-[13px] font-medium">{plural(preview.count, 'prompt')}</div>
            <ul className="flex flex-col gap-1.5 text-[12px]">
              {preview.sample.map((x, i) => (
                <li key={i}>
                  <div className="text-muted">{x.label}</div>
                  <div className="truncate font-mono">{x.text}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Dialog>
  )
}
