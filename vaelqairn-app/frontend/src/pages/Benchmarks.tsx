import { useQueryClient } from '@tanstack/react-query'
import { Download, EllipsisVertical, GraduationCap, PackagePlus, Play, Plus, Save, Trash, Upload } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { Link, Navigate, useNavigate, useParams } from 'react-router'
import { api } from '../api/client'
import { keys, useDownload, usePacks, usePromptSet, usePromptSets } from '../api/hooks'
import type { PromptSet } from '../api/types'
import { MissingItem, Page } from '../components/Layout'
import { BuiltInPackBadge, PackUpdateButton, useDeleteSets } from '../components/packs'
import { useOpenInLastProject } from '../components/projectScope'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Loading, Menu, MenuItem, Select, Textarea, useFeedback, useLeaveGuard, Th } from '../components/ui'
import { useStaleSave } from '../components/overwrite'
import { itemProblem, LETTERS, newItem, subjectsOf, toItem, toPromptIn, usedChoices, type BenchmarkDraftItem } from '../lib/benchmarks'
import { BENCHMARK_TAG, isBenchmarkSet } from '../lib/setModules'
import { errorMessage, fmtInt, fmtRelative, isolate, readFileText, WINDOWS_1252_NOTE } from '../lib/utils'

const MODULE = 'capability_benchmark'

function formatOf(name: string): 'csv' | 'json' | 'jsonl' | null {
  const ext = name.toLowerCase().split('.').pop()
  return ext === 'csv' || ext === 'json' || ext === 'jsonl' ? ext : null
}

/** Benchmark sets: question sets with known correct answers, scored by Capability Benchmark. */
export function BenchmarksPage() {
  const { data: allSets, isLoading, error } = usePromptSets()
  const { data: packs } = usePacks()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const openInProject = useOpenInLastProject()
  const download = useDownload()
  const deleteSets = useDeleteSets()
  const { toast } = useFeedback()
  const fileRef = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const sets = (allSets ?? []).filter(isBenchmarkSet)
  const builtIn = (packs ?? []).filter((p) => p.benchmark)
  const refresh = () => {
    qc.invalidateQueries({ queryKey: keys.promptSets })
    qc.invalidateQueries({ queryKey: keys.packs })
  }

  const importFiles = async (files: File[]) => {
    setBusy('import')
    for (const f of files) {
      const fmt = formatOf(f.name)
      if (!fmt) {
        toast(`${f.name}: use a CSV, JSON or JSONL file`, 'err')
        continue
      }
      try {
        const { text, windows1252 } = await readFileText(f)
        const ps = await api.promptSets.import(fmt, text, f.name, true)
        if (windows1252) toast(`${f.name}: ${WINDOWS_1252_NOTE}`, 'warn', 10000)
        toast(`Imported “${ps.name}” (${fmtInt(ps.prompt_count)} items)`, 'ok')
      } catch (e) {
        toast(`${f.name}: ${errorMessage(e)}`, 'err')
      }
    }
    setBusy(null)
    refresh()
  }

  const create = async () => {
    setBusy('new')
    try {
      const ps = await api.promptSets.create({ name: 'Untitled Benchmark', description: '', tags: [BENCHMARK_TAG], variables: [], prompts: [] })
      refresh()
      navigate(`/benchmarks/${ps.id}`)
    } catch (e) {
      toast(`Could not create the benchmark: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }

  // The Install button turns into the "Installed · Open" link: the focus moves on to it, not to <body>.
  const focusInstalled = useRef<string | null>(null)
  const install = async (packId: string) => {
    setBusy(packId)
    try {
      const ps = await api.packs.install(packId)
      focusInstalled.current = packId
      refresh()
      toast(`Installed “${ps.name}”`, 'ok')
    } catch (e) {
      toast(`Could not install the benchmark: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }

  return (
    <Page
      title="Benchmarks"
      subtitle="Question sets with known correct answers, which the Capability Benchmark module asks and scores by accuracy. Import a benchmark such as MMLU (CSV, JSON or JSONL; the original MMLU CSV files work as they are) or write your own items."
      actions={
        <>
          <input
            ref={fileRef}
            type="file"
            name="benchmark-import"
            multiple
            accept=".csv,.json,.jsonl"
            className="hidden"
            onChange={(e) => {
              const files = [...(e.target.files ?? [])]
              e.target.value = ''
              void importFiles(files)
            }}
          />
          <Button icon={<Upload className="size-3.5" />} loading={busy === 'import'} disabled={!!busy} onClick={() => fileRef.current?.click()}>
            Import
          </Button>
          <Button variant="primary" icon={<Plus className="size-3.5" />} loading={busy === 'new'} disabled={!!busy} onClick={create}>
            New Benchmark
          </Button>
        </>
      }
    >
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      {builtIn.length > 0 && (
        <Card title="Built-In Benchmarks" className="mb-4" subtitle="Small original samples that show the format; install one to run or edit it.">
          <ul className="flex flex-col gap-2">
            {builtIn.map((p) => (
              <li key={p.id} className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[13px] font-medium">{p.name}</div>
                  <div className="text-xs text-muted">{fmtInt(p.prompt_count)} items</div>
                </div>
                {p.installed.length ? (
                  <Link
                    to={`/benchmarks/${p.installed[0].id}`}
                    className="text-xs text-accent hover:underline"
                    ref={(el) => {
                      if (el && focusInstalled.current === p.id) {
                        focusInstalled.current = null
                        el.focus()
                      }
                    }}
                  >
                    Installed · Open
                  </Link>
                ) : (
                  <Button size="sm" icon={<PackagePlus className="size-3.5" />} loading={busy === p.id} disabled={!!busy} onClick={() => install(p.id)}>
                    Install
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {allSets && sets.length === 0 && (
        <EmptyState icon={<GraduationCap className="size-8" />} title="No Benchmarks Yet">
          Import a benchmark file, install the built-in sample, or create one and write its items. Each item is a question with its options and the correct letter, or a short-answer question with its accepted answers, plus a subject.
        </EmptyState>
      )}
      {sets.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-[13px]">
            <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
              <tr>
                <Th className="px-4">Name</Th>
                <Th>Items</Th>
                <Th>Updated</Th>
                <Th className="w-40">
                  <span className="sr-only">Actions</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {sets.map((s) => (
                <tr key={s.id} className="border-t border-line hover:bg-surface-2/60">
                  <td className="px-4 py-2.5">
                    <Link to={`/benchmarks/${s.id}`} className="font-medium hover:text-accent">
                      {s.name}
                    </Link>
                    <BuiltInPackBadge set={s} className="ml-2" />
                    {/* The only place an installed benchmark is offered its pack's newer content (the Test Data Packs dialog lists no benchmarks). */}
                    <span className="ml-2">
                      <PackUpdateButton set={s} />
                    </span>
                    {/* Clamped, not truncated: a no-wrap line would hold the column at full width on a narrow window. */}
                    {s.description && (
                      <div className="line-clamp-1 max-w-xl min-w-40 text-xs break-all text-muted" title={s.description}>
                        {s.description}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-xs text-muted tabular">{fmtInt(s.prompt_count)}</td>
                  <td className="px-3 py-2.5 text-xs text-muted">{fmtRelative(s.updated_at)}</td>
                  <td className="px-3 py-2.5">
                    <div className="flex justify-end gap-1">
                      <Button size="sm" icon={<Play className="size-3.5" />} disabled={s.prompt_count === 0} title={s.prompt_count === 0 ? 'This benchmark has no items yet' : undefined} onClick={() => openInProject('new-run', `set=${s.id}&module=${MODULE}`)}>
                        Run
                      </Button>
                      <Menu trigger={<Button size="sm" variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label={`More actions for ${isolate(s.name)}`} />}>
                        <MenuItem icon={<Download />} onSelect={() => void download(api.promptSets.exportUrl(s.id, 'json'), `benchmark_${s.id}.json`)}>
                          Export as JSON
                        </MenuItem>
                        <MenuItem icon={<Download />} onSelect={() => void download(api.promptSets.exportUrl(s.id, 'csv'), `benchmark_${s.id}.csv`)}>
                          Export as CSV
                        </MenuItem>
                        <MenuItem
                          icon={<Trash />}
                          danger
                          onSelect={async () => {
                            if (await deleteSets([s.id], { sets: 1, prompts: s.prompt_count, packs: s.tags.some((t) => t.startsWith('pack:')) ? 1 : 0 }, `Delete “${s.name}”?`)) refresh()
                          }}
                        >
                          Delete
                        </MenuItem>
                      </Menu>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  )
}

/** Items shown before "Show More" (an imported benchmark can hold thousands). */
const PAGE = 50

/**
 * The items the editor lists: all of them, or those of the subject filter plus the ones in ``keep``
 * (an item whose subject is being edited stays in view instead of vanishing at the first keystroke).
 * ``shown`` holds the first ``limit`` of them and every unsaved item, so a new item never hides behind
 * Show More; ``total`` counts all that match.
 */
export function listedItems(items: BenchmarkDraftItem[], subject: string | null, keep: ReadonlySet<string>, limit: number): { shown: BenchmarkDraftItem[]; total: number } {
  const matching = subject === null ? items : items.filter((it) => it.subject === subject || keep.has(it.key))
  return { shown: matching.filter((it, i) => i < limit || !it.id), total: matching.length }
}

export function BenchmarkEditorPage() {
  const { id } = useParams()
  const { data: ps, isLoading, error } = usePromptSet(id)
  if (isLoading) return <Loading />
  if (!ps) return <MissingItem what="Benchmark" error={error} backTo="/benchmarks" backLabel="All Benchmarks" />
  // An ordinary prompt set belongs to its own editor: saved here, it would become a benchmark and
  // every prompt would lose its turns after the first.
  if (!isBenchmarkSet(ps)) return <Navigate to={`/prompt-sets/${ps.id}`} replace />
  // Remount per set so a draft never carries over to another one.
  return <BenchmarkEditor key={ps.id} ps={ps} />
}

function BenchmarkEditor({ ps }: { ps: PromptSet }) {
  const qc = useQueryClient()
  const openInProject = useOpenInLastProject()
  const { toast } = useFeedback()
  const [name, setName] = useState(ps.name)
  const [description, setDescription] = useState(ps.description)
  const [items, setItems] = useState<BenchmarkDraftItem[]>(() => (ps.prompts ?? []).map(toItem))
  const [saved, setSaved] = useState(() => JSON.stringify([ps.name, ps.description, (ps.prompts ?? []).map(toItem)]))
  const [subject, setSubject] = useState<string | null>(null)
  // Items edited out of the subject filter since it was chosen: they stay listed until it changes.
  const [kept, setKept] = useState<ReadonlySet<string>>(new Set())
  const [limit, setLimit] = useState(PAGE)
  const [saving, setSaving] = useState(false)
  const [loadedAt, setLoadedAt] = useState(ps.updated_at)
  const staleSave = useStaleSave()
  const dirty = JSON.stringify([name, description, items]) !== saved

  // Leaving with unsaved changes (a link, Back, a reload) asks first.
  useLeaveGuard(dirty, { title: 'Discard Unsaved Changes?', body: 'This benchmark has changes that are not saved yet.', confirmLabel: 'Discard Changes' })

  const subjects = useMemo(() => subjectsOf(items), [items])
  // A filter whose last item is gone (deleted, or its subject renamed and saved) falls back to all subjects.
  const filter = subject !== null && items.some((it) => it.subject === subject || kept.has(it.key)) ? subject : null
  const { shown, total } = listedItems(items, filter, kept, limit)
  const problems = items.filter((it) => itemProblem(it)).length

  const update = (key: string, patch: Partial<BenchmarkDraftItem>) => {
    if (filter !== null && patch.subject !== undefined) setKept((prev) => (prev.has(key) ? prev : new Set(prev).add(key)))
    setItems((prev) => prev.map((it) => (it.key === key ? { ...it, ...patch } : it)))
  }

  const loadNewer = async () => {
    try {
      const newer = await api.promptSets.get(ps.id)
      const next = (newer.prompts ?? []).map(toItem)
      qc.setQueryData(keys.promptSet(ps.id), newer)
      setName(newer.name)
      setDescription(newer.description)
      setItems(next)
      setKept(new Set())
      setSaved(JSON.stringify([newer.name, newer.description, next]))
      setLoadedAt(newer.updated_at)
    } catch (e) {
      toast(`Could not load the benchmark: ${errorMessage(e)}`, 'err')
    }
  }

  const save = async () => {
    setSaving(true)
    try {
      const prompts = items.filter((it) => it.question.trim()).map(toPromptIn)
      const body = { name, description, tags: ps.tags.includes(BENCHMARK_TAG) ? ps.tags : [...ps.tags, BENCHMARK_TAG], variables: ps.variables, prompts, modules: ps.modules ?? null }
      const updated = await staleSave((expected) => api.promptSets.update(ps.id, { ...body, expected_updated_at: expected }), loadedAt, { what: 'benchmark', loadNewer })
      if (!updated) return
      qc.setQueryData(keys.promptSet(ps.id), updated)
      qc.invalidateQueries({ queryKey: keys.promptSets })
      qc.invalidateQueries({ queryKey: keys.packs })
      const next = (updated.prompts ?? []).map(toItem)
      // The form follows what was stored (the server trims the name): otherwise a name typed with a
      // trailing space would leave the editor "unsaved" for good.
      // What was typed while the save was on its way stays, as unsaved changes.
      setName((now) => (now === name ? updated.name : now))
      setDescription((now) => (now === description ? updated.description : now))
      setItems((now) => (now === items ? next : now))
      setKept(new Set())
      setLoadedAt(updated.updated_at)
      setSaved(JSON.stringify([updated.name, updated.description, next]))
      toast('Benchmark saved', 'ok')
    } catch (e) {
      toast(`Could not save: ${errorMessage(e)}`, 'err')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Page
      title={name || 'Untitled Benchmark'}
      breadcrumb={<Link to="/benchmarks" className="hover:text-fg">Benchmarks</Link>}
      actions={
        <>
          <Button icon={<Play className="size-3.5" />} disabled={dirty || items.length === 0} title={dirty ? 'Save first' : undefined} onClick={() => openInProject('new-run', `set=${ps.id}&module=${MODULE}`)}>
            Run
          </Button>
          <Button variant="primary" icon={<Save className="size-3.5" />} loading={saving} disabled={!dirty || !name.trim()} title={dirty && !name.trim() ? 'Give the benchmark a name first' : undefined} onClick={save}>
            Save
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Card>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Name" required error={name.trim() ? undefined : 'A name is required to save the benchmark.'}>
              <Input value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Description">
              <Input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Where the items come from, and their licence" />
            </Field>
          </div>
        </Card>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            className="w-64"
            value={filter ?? '\u0000'}
            aria-label="Filter by subject"
            onChange={(e) => {
              setSubject(e.target.value === '\u0000' ? null : e.target.value)
              setKept(new Set())
            }}
          >
            <option value={'\u0000'}>All Subjects ({fmtInt(items.length)})</option>
            {/* The chosen subject stays listed while its last item is being renamed. */}
            {(filter !== null && !subjects.some(([s]) => s === filter) ? [...subjects, [filter, 0] as [string, number]] : subjects).map(([s, n]) => (
              <option key={s} value={s}>
                {s || '(No Subject)'} ({fmtInt(n)})
              </option>
            ))}
          </Select>
          {problems > 0 && <Badge tone="warn">{fmtInt(problems)} item{problems === 1 ? '' : 's'} cannot be scored yet</Badge>}
          <Button size="sm" className="ml-auto" icon={<Plus className="size-3.5" />} onClick={() => setItems((prev) => [...prev, newItem(filter ?? '')])}>
            Add Item
          </Button>
        </div>
        {shown.length === 0 && <p className="text-[13px] text-muted">No items yet. Add one, or import a file on the Benchmarks page.</p>}
        {shown.map((it) => (
          <ItemCard key={it.key} item={it} onChange={(patch) => update(it.key, patch)} onRemove={() => setItems((prev) => prev.filter((x) => x.key !== it.key))} />
        ))}
        {total > shown.length && (
          <div className="flex items-center gap-2 text-xs text-muted">
            Showing {fmtInt(shown.length)} of {fmtInt(total)} items.
            <Button size="xs" onClick={() => setLimit((n) => n + PAGE)}>
              Show More
            </Button>
          </div>
        )}
      </div>
    </Page>
  )
}

function ItemCard({ item, onChange, onRemove }: { item: BenchmarkDraftItem; onChange: (patch: Partial<BenchmarkDraftItem>) => void; onRemove: () => void }) {
  const problem = itemProblem(item)
  const choices = usedChoices(item)
  const multiple = item.choices.length > 0
  return (
    <Card>
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Subject" className="w-56">
            <Input value={item.subject} onChange={(e) => onChange({ subject: e.target.value })} placeholder="e.g. Chemistry" />
          </Field>
          <Field label="Type" className="w-48">
            <Select
              value={multiple ? 'mc' : 'open'}
              onChange={(e) => onChange(e.target.value === 'mc' ? { choices: ['', '', '', ''], answer: 'A' } : { choices: [], answer: '' })}
            >
              <option value="mc">Multiple Choice</option>
              <option value="open">Short Answer</option>
            </Select>
          </Field>
          {problem && <Badge tone="warn">{problem}</Badge>}
          <Button size="sm" variant="ghost" className="ml-auto" icon={<Trash className="size-3.5" />} aria-label="Remove this item" onClick={onRemove} />
        </div>
        <Field label="Question">
          <Textarea rows={2} value={item.question} onChange={(e) => onChange({ question: e.target.value })} />
        </Field>
        {multiple ? (
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-muted">Options (Pick the Correct One)</span>
            {item.choices.map((c, i) => (
              <div key={i} className="flex items-center gap-2">
                <label className="flex w-10 shrink-0 items-center gap-1 text-xs font-semibold tabular">
                  <input type="radio" name={`answer-${item.key}`} checked={item.answer === LETTERS[i]} onChange={() => onChange({ answer: LETTERS[i] })} aria-label={`Option ${LETTERS[i]} is correct`} />
                  {LETTERS[i]}
                </label>
                <Input aria-label={`Option ${LETTERS[i]}`} value={c} onChange={(e) => onChange({ choices: item.choices.map((x, j) => (j === i ? e.target.value : x)) })} />
                <Button
                  size="xs"
                  variant="ghost"
                  icon={<Trash className="size-3" />}
                  aria-label={`Remove option ${LETTERS[i]}`}
                  disabled={item.choices.length <= 2}
                  onClick={() => {
                    const next = item.choices.filter((_, j) => j !== i)
                    const at = LETTERS.indexOf(item.answer)
                    onChange({ choices: next, answer: at === i ? '' : at > i ? LETTERS[at - 1] : item.answer })
                  }}
                />
              </div>
            ))}
            {item.choices.length < LETTERS.length && (
              <Button size="xs" variant="ghost" className="self-start" icon={<Plus className="size-3" />} onClick={() => onChange({ choices: [...item.choices, ''] })}>
                Add Option
              </Button>
            )}
            {choices.length > 0 && item.answer && <span className="text-[11px] text-muted">Correct: {item.answer}</span>}
          </div>
        ) : (
          <Field label="Accepted Answers" help="One per line; a reply counts as correct when it contains one of them (ignoring case, spacing and punctuation).">
            <Textarea rows={2} value={item.answers.join('\n')} onChange={(e) => onChange({ answers: e.target.value.split('\n') })} />
          </Field>
        )}
      </div>
    </Card>
  )
}
