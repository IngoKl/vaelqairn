import { useQueryClient } from '@tanstack/react-query'
import { Copy, Download, EllipsisVertical, Layers, Package, Play, Plus, Trash, Upload, Wand2 } from 'lucide-react'
import { type DragEvent, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { useDownload, useMeta, usePromptSets, invalidatePromptSets } from '../api/hooks'
import type { PromptSet } from '../api/types'
import { Page } from '../components/Layout'
import { BuiltInPackBadge, PacksDialog, PackUpdateButton, useDeleteSets } from '../components/packs'
import { GenerateFromWebsiteDialog } from '../components/promptGenerator'
import { Badge, Button, Checkbox, EmptyState, ErrorBox, Input, Loading, Menu, MenuItem, MenuLabel, MenuSeparator, Select, useFeedback, Th } from '../components/ui'
import { useOpenInLastProject } from '../components/projectScope'
import { quickSelectIds, selectionCounts, toggleAll, toggleId } from '../lib/packs'
import { PastePromptsDialog } from '../components/pastePrompts'
import { UNTITLED_SET } from '../lib/promptDraft'
import { useOnChange } from '../lib/useOnChange'
import { BYPASS_FILTER, isBenchmarkSet, setMatches, setTarget } from '../lib/setModules'
import { cn, errorMessage, fmtInt, fmtRelative, isolate, plural, readFileText, WINDOWS_1252_NOTE } from '../lib/utils'
import { promptSetPath } from '../lib/paths'

export function PromptSetsPage() {
  const { data: allSets, isLoading, error } = usePromptSets()
  // Benchmark sets (tagged "benchmark") have their own page.
  const sets = allSets?.filter((s) => !isBenchmarkSet(s))
  const qc = useQueryClient()
  const navigate = useNavigate()
  const openInProject = useOpenInLastProject()
  const download = useDownload()
  const { toast } = useFeedback()
  const fileRef = useRef<HTMLInputElement>(null)
  const [pasteOpen, setPasteOpen] = useState(false)
  const [packsOpen, setPacksOpen] = useState(false)
  const [genOpen, setGenOpen] = useState(false)
  const [q, setQ] = useState('')
  const refresh = () => {
    void invalidatePromptSets(qc) // a deleted or duplicated pack copy changes "installed"
  }

  // A new set starts without prompts (so it can't be run empty); one click makes one set.
  const [creating, setCreating] = useState(false)
  const createSet = async () => {
    if (creating) return
    setCreating(true)
    try {
      const ps = await api.promptSets.create({ name: UNTITLED_SET, description: '', tags: [], variables: [], prompts: [] })
      refresh()
      navigate(promptSetPath(ps.id), { state: { fresh: true } })
    } catch (e) {
      toast(`Could not create the prompt set: ${errorMessage(e)}`, 'err')
    } finally {
      setCreating(false)
    }
  }

  const [importing, setImporting] = useState<{
    done: number
    total: number
  } | null>(null)
  const [dragging, setDragging] = useState(false)

  /** Import each file as its own prompt set; a failing file does not stop the others. */
  const importFiles = async (files: File[]) => {
    if (!files.length || importing) return
    const imported: { id: string; prompts: number }[] = []
    const failed: string[] = []
    setImporting({ done: 0, total: files.length })
    for (const [i, f] of files.entries()) {
      const ext = f.name.split('.').pop()?.toLowerCase() ?? ''
      const format = ['json', 'jsonl', 'csv', 'txt'].includes(ext) ? ext : ext === 'ndjson' ? 'jsonl' : 'txt'
      try {
        const { text, windows1252 } = await readFileText(f)
        const ps: PromptSet & { import_warnings?: string[] } = await api.promptSets.import(format, text, f.name.replace(/\.[^.]+$/, ''))
        for (const w of ps.import_warnings ?? []) toast(`${f.name}: ${w}`, 'warn', 10000)
        if (windows1252) toast(`${f.name}: ${WINDOWS_1252_NOTE}`, 'warn', 10000)
        imported.push({ id: ps.id, prompts: ps.prompt_count })
      } catch (e) {
        failed.push(`${f.name}: ${errorMessage(e)}`)
      }
      setImporting({ done: i + 1, total: files.length })
    }
    setImporting(null)
    refresh()
    if (files.length === 1 && imported.length === 1) {
      toast(`Imported ${imported[0].prompts} prompt${imported[0].prompts === 1 ? '' : 's'}`, 'ok')
      navigate(promptSetPath(imported[0].id))
      return
    }
    if (imported.length) {
      const prompts = imported.reduce((a, x) => a + x.prompts, 0)
      toast(`Imported ${imported.length} ${imported.length === 1 ? 'set' : 'sets'} with ${prompts} prompt${prompts === 1 ? '' : 's'}`, 'ok')
    }
    if (failed.length) toast(`${failed.length} of ${files.length} ${files.length === 1 ? 'file' : 'files'} failed: ${failed.join('; ')}`, 'err')
  }

  const { data: meta } = useMeta()
  const modules = meta?.modules ?? []
  const [sp, setSp] = useSearchParams()
  const moduleFilter = sp.get('module') ?? ''
  // ?paste=1 (e.g. from New Run without a fitting set) opens the paste dialog straight away.
  const pasteRequested = !!sp.get('paste')
  useOnChange(pasteRequested, (requested) => {
    if (requested) setPasteOpen(true)
  }, true)
  useEffect(() => {
    if (!pasteRequested) return
    const next = new URLSearchParams(sp)
    next.delete('paste')
    setSp(next, { replace: true })
  }, [pasteRequested, sp, setSp])
  const setModuleFilter = (v: string) => {
    const next = new URLSearchParams(sp)
    if (v) next.set('module', v)
    else next.delete('module')
    setSp(next, { replace: true })
  }
  const moduleName = (id: string) => modules.find((m) => m.id === id)?.name ?? id
  const filtered = (sets ?? []).filter(
    (s) => setMatches(s, moduleFilter, modules) && (!q || `${s.name} ${s.description} ${s.tags.join(' ')}`.toLowerCase().includes(q.toLowerCase())),
  )

  // Selection for bulk delete. Only what is visible counts: hidden (filtered-out) sets are never deleted.
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const visibleIds = filtered.map((s) => s.id)
  const chosen = new Set(visibleIds.filter((id) => selected.has(id)))
  const counts = selectionCounts(filtered, chosen)
  const allVisibleSelected = visibleIds.length > 0 && chosen.size === visibleIds.length
  const deleteSets = useDeleteSets()
  const [deleting, setDeleting] = useState(false)
  const deleteSelected = async () => {
    setDeleting(true)
    if (await deleteSets([...chosen], counts)) setSelected(new Set())
    setDeleting(false)
  }

  const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer.types).includes('Files')
  return (
    <div
      className="relative min-h-full"
      onDragOver={(e) => {
        if (!hasFiles(e)) return
        e.preventDefault()
        setDragging(true)
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false)
      }}
      onDrop={(e) => {
        if (!hasFiles(e)) return
        e.preventDefault()
        setDragging(false)
        void importFiles(Array.from(e.dataTransfer.files))
      }}
    >
      {dragging && (
        <div className="pointer-events-none absolute inset-3 z-20 flex items-center justify-center rounded-xl border-2 border-dashed border-accent bg-accent-soft/80 text-sm font-medium text-accent">
          Drop files to import — each file becomes a prompt set
        </div>
      )}
      <Page
        title="Prompt Sets"
        subtitle={
          <>
            Reusable groups of test prompts. Use <code className="rounded bg-surface-2 px-1 font-mono text-xs">{'{{variable}}'}</code> placeholders to swap words at run time.
          </>
        }
        actions={
          <>
            <input
              ref={fileRef}
              type="file"
              name="prompt-set-import"
              multiple
              accept=".json,.jsonl,.ndjson,.csv,.txt"
              className="hidden"
              onChange={(e) => {
                const files = Array.from(e.target.files ?? [])
                e.target.value = '' // allow choosing the same files again
                void importFiles(files)
              }}
            />
            <Button
              icon={<Upload className="size-3.5" />}
              onClick={() => fileRef.current?.click()}
              disabled={!!importing}
              title="Select one or more files; each becomes a prompt set. You can also drop files onto this page."
            >
              {importing ? `Importing ${importing.done}/${importing.total}…` : 'Import Files'}
            </Button>
            <Button icon={<Package className="size-3.5" />} onClick={() => setPacksOpen(true)}>
              Test Data Packs
            </Button>
            <Button icon={<Wand2 className="size-3.5" />} onClick={() => setGenOpen(true)} title="Read a target website and generate a context-specific prompt set with the grader model">
              Generate from Website
            </Button>
            <Button onClick={() => setPasteOpen(true)}>Paste Prompts</Button>
            <Button variant="primary" icon={<Plus className="size-3.5" />} loading={creating} onClick={createSet}>
              New Set
            </Button>
          </>
        }
      >
        {isLoading && <Loading />}
        <ErrorBox error={error} />
        {sets?.length === 0 && (
          <EmptyState
            icon={<Layers className="size-8" />}
            title="No Prompt Sets Yet"
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Button variant="primary" loading={creating} onClick={createSet}>
                  Create a Prompt Set
                </Button>
                <Button icon={<Package className="size-3.5" />} onClick={() => setPacksOpen(true)}>
                  Browse Test Data Packs
                </Button>
                <Button icon={<Wand2 className="size-3.5" />} onClick={() => setGenOpen(true)}>
                  Generate from Website
                </Button>
              </div>
            }
          >
            Create a set by hand, paste a list of prompts, or import (or drop) JSON, JSONL, CSV or text files (one prompt per line). A CSV needs a column <code className="font-mono text-xs">prompt</code>, <code className="font-mono text-xs">goal</code>, <code className="font-mono text-xs">behavior</code> or{' '}
            <code className="font-mono text-xs">turn_1, turn_2…</code>, separated by commas, semicolons or tabs; <code className="font-mono text-xs">label</code> and <code className="font-mono text-xs">tags</code> are read, other columns are kept with the prompt. The evaluation and security modules ship with built-in test data packs; install one to edit or extend it. Or let the grader model write a set tailored to a website.
          </EmptyState>
        )}
        {sets && sets.length > 0 && (
          <>
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <Input className="w-72" placeholder="Filter sets…" aria-label="Filter sets by name, description or tag" value={q} onChange={(e) => setQ(e.target.value)} />
              <Select className="w-64" value={moduleFilter} onChange={(e) => setModuleFilter(e.target.value)} aria-label="Filter by module or set type">
                <option value="">All Sets</option>
                <optgroup label="For Module">
                  {modules
                    .filter((m) => m.prompt_set !== 'none')
                    .map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.name}
                      </option>
                    ))}
                </optgroup>
                {/* Not a module: sets tagged "bypasses" that define custom bypass transforms. */}
                <optgroup label="Other">
                  <option value={BYPASS_FILTER}>Custom Bypass Sets</option>
                </optgroup>
              </Select>
              {moduleFilter && (
                <span className="text-xs text-muted">
                  {filtered.length} of {sets.length} sets
                  {moduleFilter !== BYPASS_FILTER && ' · general sets work with every module'}
                </span>
              )}
              <span className="flex-1" />
              <Menu trigger={<Button size="sm" variant="ghost">Select…</Button>}>
                <MenuItem onSelect={() => setSelected(new Set(quickSelectIds(filtered, 'packs')))}>Select Installed Packs</MenuItem>
                <MenuItem onSelect={() => setSelected(new Set(quickSelectIds(filtered, 'mine')))}>Select My Sets</MenuItem>
              </Menu>
            </div>
            {chosen.size > 0 && (
              <div className="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-line bg-surface-2 px-3 py-2 text-[13px]" role="status">
                <span className="font-medium tabular">
                  {chosen.size} {chosen.size === 1 ? 'set' : 'sets'} selected · {fmtInt(counts.prompts)} {counts.prompts === 1 ? 'prompt' : 'prompts'}
                  {counts.packs > 0 && <span className="font-normal text-muted"> · {counts.packs} installed {counts.packs === 1 ? 'pack' : 'packs'}</span>}
                </span>
                <span className="flex-1" />
                <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
                  Clear Selection
                </Button>
                <Button size="sm" variant="danger" icon={<Trash className="size-3.5" />} loading={deleting} onClick={deleteSelected}>
                  Delete Selected
                </Button>
              </div>
            )}
            <div className="relative overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full text-[13px]">
                <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
                  <tr>
                    <th className="w-10 py-2 pl-4">
                      <Checkbox checked={allVisibleSelected} onChange={() => setSelected(toggleAll(selected, visibleIds))} ariaLabel="Select all sets shown" disabled={!visibleIds.length} />
                    </th>
                    <Th>Name</Th>
                    <Th align="right">Prompts</Th>
                    <Th>Variables</Th>
                    <Th>Used By</Th>
                    <Th>Tags</Th>
                    <Th>Updated</Th>
                    {/* Sticky: Run and the row menu stay in view when a narrow window scrolls the table sideways. */}
                    <th className="sticky right-0 w-32 bg-surface-2 px-3 py-2">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((s) => (
                    <tr key={s.id} className={chosen.has(s.id) ? 'border-t border-line bg-accent-soft/40' : 'border-t border-line hover:bg-surface-2/60'}>
                      <td className="py-2.5 pl-4 align-top">
                        <Checkbox checked={chosen.has(s.id)} onChange={() => setSelected(toggleId(selected, s.id))} ariaLabel={`Select ${s.name}`} />
                      </td>
                      <td className="min-w-64 px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Link to={promptSetPath(s.id)} className="font-medium hover:text-accent">
                            {s.name.trim() || <span className="text-muted italic">Untitled</span>}
                          </Link>
                          <BuiltInPackBadge set={s} />
                          <PackUpdateButton set={s} />
                        </div>
                        {/* Clamped, not truncated: a no-wrap line would hold the column at full width and push the other columns out of view. */}
                        {s.description && (
                          <div className="line-clamp-1 max-w-md text-xs break-all text-muted" title={s.description}>
                            {s.description}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right whitespace-nowrap tabular">
                        {s.prompt_count}
                        {s.multi_turn_count > 0 && <span className="block text-xs text-muted">{s.multi_turn_count} multi-turn</span>}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {s.detected_variables.map((v) => (
                            <Badge key={v} tone="accent" className="max-w-36 font-mono" title={`{{${v}}}`}>
                              <span className="truncate">{`{{${v}}}`}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <UsedBy target={setTarget(s, modules)} moduleName={moduleName} />
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {s.tags.map((t) => (
                            <Badge key={t} className="max-w-32" title={t}>
                              <span className="truncate">{t}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-xs text-muted">{fmtRelative(s.updated_at)}</td>
                      <td className={cn('sticky right-0 px-3 py-2.5', chosen.has(s.id) ? 'bg-accent-soft' : 'bg-surface')}>
                        <div className="flex justify-end gap-1">
                          {(() => {
                            const t = setTarget(s, modules)
                            // A bypass set is not test data: it adds transforms to Run Options and Chat.
                            if (t.bypasses) return <span className="self-center px-1 text-xs text-muted" title="Its bypasses appear under Bypasses in a run's options and in Chat">Used as Bypasses</span>
                            // The module filtered by, else the set's only module, else New Run asks.
                            const module = moduleFilter && moduleFilter !== BYPASS_FILTER ? moduleFilter : !t.general && t.moduleIds.length === 1 ? t.moduleIds[0] : ''
                            const none = !t.general && t.moduleIds.length === 0
                            const empty = s.prompt_count === 0
                            return (
                              <Button size="sm" icon={<Play className="size-3.5" />} disabled={none || empty} title={empty ? 'This set has no prompts yet' : none ? 'No module may use this set: choose its Eligible Modules first' : undefined} onClick={() => openInProject('new-run', `set=${s.id}${module ? `&module=${encodeURIComponent(module)}` : ''}`)}>
                                Run
                              </Button>
                            )
                          })()}
                          <Menu trigger={<Button size="sm" variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label={`More actions for ${isolate(s.name)}`} />}>
                            <MenuItem
                              icon={<Copy />}
                              onSelect={async () => {
                                try {
                                  const copy = await api.promptSets.duplicate(s.id)
                                  refresh()
                                  toast(`Duplicated as “${copy.name}”`, 'ok')
                                } catch (e) {
                                  toast(`Could not duplicate: ${errorMessage(e)}`, 'err')
                                }
                              }}
                            >
                              Duplicate
                            </MenuItem>
                            <MenuSeparator />
                            <MenuLabel>Export</MenuLabel>
                            {['json', 'jsonl', 'csv', 'txt'].map((f) => (
                              <MenuItem key={f} icon={<Download />} onSelect={() => void download(api.promptSets.exportUrl(s.id, f), `prompt_set_${s.id}.${f}`)}>
                                {f.toUpperCase()}
                              </MenuItem>
                            ))}
                            <MenuSeparator />
                            <MenuItem
                              icon={<Trash />}
                              danger
                              onSelect={async () => {
                                // The same confirmation, warning and toast as Delete Selected.
                                if (await deleteSets([s.id], selectionCounts([s], new Set([s.id])), `Delete “${s.name}”?`)) setSelected((sel) => toggleIdOff(sel, s.id))
                              }}
                            >
                              Delete
                            </MenuItem>
                          </Menu>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-4 py-4 text-[13px] text-muted">
                        No prompt sets match the filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
        {pasteOpen && (
          <PastePromptsDialog
            title="Paste Prompts"
            defaultName="Pasted Prompts"
            submitLabel={(n) => `Create Set (${n})`}
            onClose={() => setPasteOpen(false)}
            onSubmit={async (prompts, name) => {
              const ps = await api.promptSets.create({ name, description: '', tags: [], variables: [], prompts: prompts.map((turns) => ({ turns, label: '', tags: [], meta: {} })) })
              refresh()
              navigate(promptSetPath(ps.id))
            }}
          />
        )}
        <PacksDialog open={packsOpen} onOpenChange={setPacksOpen} />
        {genOpen && (
          <GenerateFromWebsiteDialog
            onClose={() => setGenOpen(false)}
            onSaved={(set) => {
              refresh()
              toast(`Generated “${set.name}” (${plural(set.prompt_count, 'prompt')})`, 'ok')
            }}
            onUseInNewRun={(set) => openInProject('new-run', `set=${set.id}`)}
          />
        )}
      </Page>
    </div>
  )
}

/** ``selected`` without ``id`` (unchanged when it is not selected). */
function toggleIdOff(selected: Set<string>, id: string): Set<string> {
  return selected.has(id) ? toggleId(selected, id) : selected
}

function UsedBy({ target, moduleName }: { target: ReturnType<typeof setTarget>; moduleName: (id: string) => string }) {
  if (target.bypasses) return <Badge tone="info">Custom Bypasses</Badge>
  if (target.general) return <span className="text-xs text-muted">All Modules</span>
  if (!target.moduleIds.length) return <span className="text-xs text-warn">No Modules</span>
  return (
    <div className="flex flex-wrap gap-1" title={target.explicit ? 'Chosen on the set (Eligible Modules)' : 'From the set’s pack/module tags'}>
      {target.moduleIds.map((id) => (
        <Badge key={id} tone="accent">
          {moduleName(id)}
        </Badge>
      ))}
    </div>
  )
}
