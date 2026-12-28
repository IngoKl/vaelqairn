import { useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Download, MessageSquarePlus, Play, Plus, Save, Trash } from 'lucide-react'
import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react'
import { Link, Navigate, useLocation, useParams } from 'react-router'
import { api } from '../api/client'
import { keys, useDownload, useMeta, usePromptSet, usePromptSets, invalidatePromptSets } from '../api/hooks'
import type { PromptIn, PromptSet, VariableDef } from '../api/types'
import { MissingItem, Page } from '../components/Layout'
import { TagEditor } from '../components/misc'
import { BuiltInPackBadge } from '../components/packs'
import { Badge, Button, Card, Checkbox, ErrorBox, Field, Input, Loading, Menu, MenuItem, Select, Textarea, useFeedback, useLeaveGuard } from '../components/ui'
import { useOpenInLastProject } from '../components/projectScope'
import { useStaleSave } from '../components/overwrite'
import { groupModules } from '../lib/moduleGroups'
import { PastePromptsDialog } from '../components/pastePrompts'
import { automaticTarget, eligibleModuleIds, isBenchmarkSet, setTarget } from '../lib/setModules'
import { draftPromptKey, isBlankNewSet, keepClientKeys, matchingPromptKeys, newDraftPrompt, promptPage, PROMPTS_PER_PAGE, toPromptIn, type DraftPrompt } from '../lib/promptDraft'
import { useOnChange } from '../lib/useOnChange'
import { cn, findVariables, fmtInt, isolate } from '../lib/utils'
import { benchmarkPath } from '../lib/paths'

/** The save shortcut as this platform writes it. */
const SAVE_KEYS = typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/.test(navigator.userAgent) ? '⌘S' : 'Ctrl+S'

interface Draft { name: string; description: string; tags: string[]; variables: VariableDef[]; prompts: DraftPrompt[]; modules: string[] | null }

function toDraft(ps: PromptSet): Draft {
  return {
    name: ps.name,
    description: ps.description,
    tags: ps.tags,
    variables: ps.variables,
    prompts: (ps.prompts ?? []).map((p) => ({ id: p.id, turns: p.turns.length ? p.turns : [''], label: p.label, tags: p.tags, meta: p.meta })),
    modules: ps.modules ?? null,
  }
}

export function PromptSetEditorPage() {
  const { id } = useParams()
  const { data: ps } = usePromptSet(id)
  if (ps && isBenchmarkSet(ps)) return <Navigate to={benchmarkPath(ps.id)} replace />
  // Remount per set so a draft never carries over to another set.
  return <PromptSetEditor key={id} id={id} />
}

function PromptSetEditor({ id }: { id: string | undefined }) {
  const { data: ps, isLoading, error } = usePromptSet(id)
  const qc = useQueryClient()
  const openInProject = useOpenInLastProject()
  const download = useDownload()
  const { toast } = useFeedback()
  const { data: meta } = useMeta()
  const runnable = (meta?.modules ?? []).filter((m) => m.prompt_set !== 'none' && !m.interactive)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [saved, setSaved] = useState<string>('')
  const [loadedAt, setLoadedAt] = useState('')
  const staleSave = useStaleSave()
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<unknown>(null)
  const [bulkOpen, setBulkOpen] = useState(false)
  // Focus the prompt that "Add Prompt" / "Add Conversation" just created.
  const [focusNew, setFocusNew] = useState(false)
  // A large set is edited a page at a time. The search keeps what matched when it was typed, so a row
  // doesn't vanish while its text is being changed.
  const [page, setPage] = useState(0)
  const [query, setQuery] = useState('')
  const [matches, setMatches] = useState<Set<string> | null>(null)

  // A set New Set just created and the user left without saving anything is removed again, so an
  // abandoned click leaves no empty "Untitled Prompt Set" behind. The check runs after the cleanup,
  // so StrictMode's immediate remount (``mounted`` true again) keeps it.
  const fresh = !!(useLocation().state as { fresh?: boolean } | null)?.fresh
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      if (!fresh || !id) return
      setTimeout(() => {
        const current = qc.getQueryData<PromptSet>(keys.promptSet(id))
        if (mounted.current || !current || !isBlankNewSet(current)) return
        void api.promptSets
          .remove(id)
          .then(() => invalidatePromptSets(qc))
          .catch(() => undefined)
      }, 0)
    }
  }, [fresh, id, qc])

  // The first load fills the draft; later refetches never overwrite edits (Save does that itself).
  if (ps && saved === '') {
    const d = toDraft(ps)
    setDraft(d)
    setSaved(JSON.stringify(d))
    setLoadedAt(ps.updated_at)
  }

  const dirty = draft !== null && JSON.stringify(draft) !== saved
  const detected = useMemo(() => findVariables((draft?.prompts ?? []).flatMap((p) => p.turns)), [draft?.prompts])
  // Set tags worth offering: a module: tag per module, bypasses, and what other sets use. Not pack:
  // (only installing a pack sets it) nor benchmark (benchmarks have their own page).
  const { data: allSets } = usePromptSets()
  const setTagSuggestions = useMemo(
    () =>
      [...new Set([...(meta?.modules ?? []).filter((m) => m.prompt_set !== 'none' && !m.interactive).map((m) => `module:${m.id}`), 'bypasses', ...(allSets ?? []).flatMap((s) => s.tags)])]
        .filter((t) => !t.startsWith('pack:') && t !== 'benchmark')
        .sort(),
    [meta, allSets],
  )

  // Leaving with unsaved changes (a link, Back, a reload) asks first.
  useLeaveGuard(dirty, { title: 'Discard Unsaved Changes?', body: 'This prompt set has changes that are not saved yet.', confirmLabel: 'Discard Changes' })

  // ``sent``: the draft a save took. What was typed while it was on its way stays, as unsaved changes.
  const show = (stored: PromptSet, sent?: Draft) => {
    const d = toDraft(stored)
    // A save leaves out prompts without text: the rows it stored are the others, in their order.
    if (sent) d.prompts = keepClientKeys(d.prompts, sent.prompts.filter((p) => p.turns.some((t) => t.trim() !== '')))
    setDraft((current) => (sent && current !== sent ? current : d))
    // New prompts get their ids from the save: a search would lose sight of them.
    if (matches) setMatches(matchingPromptKeys(d.prompts, query))
    setSaved(JSON.stringify(d))
    setLoadedAt(stored.updated_at)
  }
  const loadNewer = async () => {
    try {
      if (!id) return
      const newer = await api.promptSets.get(id)
      qc.setQueryData(keys.promptSet(id), newer)
      show(newer)
    } catch (e) {
      setSaveError(e)
    }
  }

  const save = async () => {
    // One save at a time: the shortcut can fire again before the first response is back.
    if (!draft || !id || saving) return
    setSaving(true)
    setSaveError(null)
    try {
      const prompts = draft.prompts.map((p) => ({ ...toPromptIn(p), turns: p.turns.filter((t) => t.trim() !== '') })).filter((p) => p.turns.length > 0)
      const variables = draft.variables.filter((v) => v.name.trim())
      const updated = await staleSave((expected) => api.promptSets.update(id, { ...draft, prompts, variables, expected_updated_at: expected }), loadedAt, { what: 'prompt set', loadNewer })
      if (!updated) return
      qc.setQueryData(keys.promptSet(id), updated)
      void invalidatePromptSets(qc)
      show(updated, draft)
      toast('Prompt set saved', 'ok')
    } catch (e) {
      setSaveError(e)
    } finally {
      setSaving(false)
    }
  }

  // Ctrl+S saves. An effect event reads the current draft, so the listener is added once, not every render.
  const onSaveKey = useEffectEvent((e: KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') {
      e.preventDefault()
      if (dirty && !saving && draft?.name.trim()) void save()
    }
  })
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => onSaveKey(e)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // Only when there is nothing to show: a refresh in the background that failed (the server is restarting)
  // must not take the editor away, with the prompts typed into it.
  if (error && !draft) return <MissingItem what="Prompt Set" error={error} backTo="/prompt-sets" backLabel="Prompt Sets" />
  if (isLoading || !draft) return <Loading />

  const setPrompt = (i: number, p: Partial<PromptIn>) => setDraft({ ...draft, prompts: draft.prompts.map((x, j) => (j === i ? { ...x, ...p } : x)) })
  const move = (i: number, d: number) => {
    const ps2 = [...draft.prompts]
    const [x] = ps2.splice(i, 1)
    ps2.splice(i + d, 0, x)
    setDraft({ ...draft, prompts: ps2 })
  }
  const shown = promptPage(draft.prompts, matches, page)
  const search = (text: string) => {
    setQuery(text)
    setMatches(matchingPromptKeys(draft.prompts, text))
    setPage(0)
    setFocusNew(false)
  }
  const turnPage = (to: number) => {
    setPage(to)
    setFocusNew(false)
    document.getElementById('main')?.scrollTo({ top: 0 })
  }
  const addPrompt = (turns: string[]) => {
    setQuery('')
    setMatches(null)
    setPage(Math.floor(draft.prompts.length / PROMPTS_PER_PAGE))
    setFocusNew(true)
    setDraft({ ...draft, prompts: [...draft.prompts, newDraftPrompt(turns)] })
  }
  // What Run… opens: the set's only module straight away, else New Run's module picker.
  const runTarget = setTarget({ tags: draft.tags, modules: draft.modules }, runnable)
  const noModule = !runTarget.general && !runTarget.bypasses && runTarget.moduleIds.length === 0
  const runModule = !runTarget.general && runTarget.moduleIds.length === 1 ? runTarget.moduleIds[0] : ''
  const hasPrompt = draft.prompts.some((p) => p.turns.some((t) => t.trim()))
  const allVars = [...draft.variables.map((v) => v.name), ...detected.filter((d) => !draft.variables.some((v) => v.name === d))]
  const varDef = (name: string): VariableDef => draft.variables.find((v) => v.name === name) ?? { name, default: '', description: '' }
  const setVar = (name: string, patch: Partial<VariableDef>) => {
    const exists = draft.variables.some((v) => v.name === name)
    setDraft({ ...draft, variables: exists ? draft.variables.map((v) => (v.name === name ? { ...v, ...patch } : v)) : [...draft.variables, { ...varDef(name), ...patch }] })
  }

  return (
    <Page
      wide
      breadcrumb={<Link to="/prompt-sets" className="hover:text-fg">Prompt Sets</Link>}
      title={
        <span className="flex min-w-0 items-center gap-2">
          <span className="truncate">{draft.name || 'Untitled'}</span>
          <BuiltInPackBadge set={draft} />
        </span>
      }
      docTitle={draft.name || 'Untitled'}
      subtitle={`${draft.prompts.length} prompt${draft.prompts.length === 1 ? '' : 's'} · ${draft.prompts.filter((p) => p.turns.length > 1).length} multi-turn${dirty ? ` · unsaved changes (${SAVE_KEYS} saves)` : ''}`}
      actions={
        <>
          {/* The export is the stored set: with unsaved changes it would not hold what the editor shows. */}
          <Menu
            trigger={
              <Button icon={<Download className="size-3.5" />} disabled={dirty} title={dirty ? 'Save first: the export holds the saved set' : undefined}>
                Export
              </Button>
            }
          >
            {['json', 'jsonl', 'csv', 'txt'].map((f) => (
              <MenuItem key={f} onSelect={() => id && void download(api.promptSets.exportUrl(id, f), `prompt_set_${id}.${f}`)}>
                {f.toUpperCase()}
              </MenuItem>
            ))}
          </Menu>
          {/* A bypass set is not test data (its transforms appear under Bypasses); no module: nothing to run. */}
          {!runTarget.bypasses && (
            <Button
              icon={<Play className="size-3.5" />}
              disabled={dirty || noModule || !hasPrompt}
              title={dirty ? 'Save first' : !hasPrompt ? 'Add a prompt first' : noModule ? 'No module may use this set: choose its Eligible Modules first' : undefined}
              onClick={() => openInProject('new-run', `set=${id}${runModule ? `&module=${encodeURIComponent(runModule)}` : ''}`)}
            >
              Run…
            </Button>
          )}
          <Button variant="primary" icon={<Save className="size-3.5" />} disabled={!dirty || !draft.name.trim()} title={dirty && !draft.name.trim() ? 'Give the set a name first' : undefined} loading={saving} onClick={save}>
            Save
          </Button>
        </>
      }
    >
      <ErrorBox error={saveError} className="mb-4" />
      <div className="grid gap-5 lg:grid-cols-[1fr_320px]">
        <div className="flex min-w-0 flex-col gap-2">
          {draft.prompts.length === 0 && (
            <p className="rounded-lg border border-dashed border-line-strong px-4 py-6 text-center text-[13px] text-muted">No prompts yet. Add a prompt or a conversation, or paste several with Bulk Add.</p>
          )}
          {draft.prompts.length > PROMPTS_PER_PAGE && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Input className="w-64" placeholder="Search prompts…" aria-label="Search prompts" value={query} onChange={(e) => search(e.target.value)} />
              <Pager shown={shown} onPage={turnPage} />
            </div>
          )}
          {matches && shown.total === 0 && <p className="text-[13px] text-muted">No prompt matches “{query}”.</p>}
          {shown.indices.map((i) => {
            const p = draft.prompts[i]
            return (
              <PromptRow
                key={draftPromptKey(p, i)}
                index={i}
                prompt={p}
                count={draft.prompts.length}
                movable={!matches}
                onChange={(patch) => setPrompt(i, patch)}
                onMove={(d) => move(i, d)}
                onDelete={() => setDraft({ ...draft, prompts: draft.prompts.filter((_, j) => j !== i) })}
                autoFocus={focusNew && i === draft.prompts.length - 1}
              />
            )
          })}
          {shown.pages > 1 && (
            <div className="flex justify-end">
              <Pager shown={shown} onPage={turnPage} />
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <Button icon={<Plus className="size-3.5" />} onClick={() => addPrompt([''])}>
              Add Prompt
            </Button>
            <Button icon={<MessageSquarePlus className="size-3.5" />} onClick={() => addPrompt(['', ''])}>
              Add Conversation
            </Button>
            <Button variant="ghost" onClick={() => setBulkOpen(true)}>
              Bulk Add…
            </Button>
          </div>
        </div>

        <div className="flex flex-col gap-4 lg:sticky lg:top-4 lg:self-start">
          <Card title="Details">
            <div className="flex flex-col gap-3">
              <Field label="Name" required error={draft.name.trim() ? undefined : 'A name is required to save the set.'}>
                <Input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
              </Field>
              <Field label="Description">
                <Textarea rows={3} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
              </Field>
              <Field label="Tags" help={<>The set&apos;s own tags: <code className="font-mono">pack:&lt;id&gt;</code> and <code className="font-mono">module:&lt;id&gt;</code> pick its modules (see Eligible Modules), <code className="font-mono">bypasses</code> makes it a custom bypass set.</>}>
                <TagEditor tags={draft.tags} onChange={(tags) => setDraft({ ...draft, tags })} suggestions={setTagSuggestions} />
              </Field>
            </div>
          </Card>
          <PromptRoles prompts={draft.prompts} />
          <EligibleModules tags={draft.tags} value={draft.modules} onChange={(modules) => setDraft({ ...draft, modules })} />
          <Card title="Variables" subtitle="Replaced at run time; several values sweep the prompts">
            {allVars.length === 0 ? (
              <p className="text-[13px] text-muted">
                Write <code className="rounded bg-surface-2 px-1 font-mono text-xs">{'{{word}}'}</code> in a prompt to create a variable. Escape a literal brace pair with <code className="font-mono text-xs">{'\\{{'}</code>.
              </p>
            ) : (
              <div className="flex flex-col gap-3">
                {allVars.map((name) => {
                  const v = varDef(name)
                  const used = detected.includes(name)
                  return (
                    <div key={name} className="rounded-md border border-line p-2.5">
                      <div className="mb-2 flex items-center justify-between">
                        <Badge tone={used ? 'accent' : 'warn'} className="font-mono" title={used ? 'used in prompts' : 'not used in any prompt'}>{`{{${name}}}`}</Badge>
                        {!used && (
                          <button className="text-xs text-muted hover:text-err" onClick={() => setDraft({ ...draft, variables: draft.variables.filter((x) => x.name !== name) })}>
                            Remove
                          </button>
                        )}
                      </div>
                      <div className="flex flex-col gap-2">
                        <Input placeholder="Default value (optional)" aria-label={`Default value of ${name}`} value={v.default} onChange={(e) => setVar(name, { default: e.target.value })} />
                        <Input placeholder="Description" aria-label={`Description of ${name}`} value={v.description} onChange={(e) => setVar(name, { description: e.target.value })} />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </Card>
        </div>
      </div>
      {bulkOpen && (
        <PastePromptsDialog
          title="Bulk Add Prompts"
          submitLabel={(n) => `Add ${n}`}
          onClose={() => setBulkOpen(false)}
          onSubmit={(items) => {
            const kept = draft.prompts.filter((p) => p.turns.some((t) => t.trim()))
            // Show what was added: a search or an earlier page would hide it.
            setQuery('')
            setMatches(null)
            setPage(Math.floor(kept.length / PROMPTS_PER_PAGE))
            setFocusNew(false)
            setDraft({ ...draft, prompts: [...kept, ...items.map((turns) => newDraftPrompt(turns))] })
            setBulkOpen(false)
          }}
        />
      )}
    </Page>
  )
}

function Pager({ shown, onPage }: { shown: { page: number; pages: number; total: number }; onPage: (p: number) => void }) {
  if (shown.pages < 2) return null
  const first = shown.page * PROMPTS_PER_PAGE + 1
  return (
    <div className="flex items-center gap-2 text-xs text-muted tabular">
      {fmtInt(first)}–{fmtInt(Math.min(shown.total, first + PROMPTS_PER_PAGE - 1))} of {fmtInt(shown.total)}
      <Button size="xs" disabled={shown.page === 0} onClick={() => onPage(shown.page - 1)}>
        Previous
      </Button>
      <Button size="xs" disabled={shown.page === shown.pages - 1} onClick={() => onPage(shown.page + 1)}>
        Next
      </Button>
    </div>
  )
}

function PromptRow({ index, prompt, count, movable, onChange, onMove, onDelete, autoFocus }: { index: number; prompt: PromptIn; count: number; /** Off in search results, where the neighbour it would swap with isn't shown. */ movable: boolean; onChange: (p: Partial<PromptIn>) => void; onMove: (d: number) => void; onDelete: () => void; autoFocus?: boolean }) {
  const multi = prompt.turns.length > 1
  return (
    <div className="group rounded-lg border border-line bg-surface p-3 shadow-xs">
      <div className="flex gap-3">
        <div className="flex w-7 shrink-0 flex-col items-center gap-1 pt-1">
          <span className="text-xs font-semibold text-faint tabular">{index + 1}</span>
          <div className="flex flex-col">
            <button className="rounded p-0.5 text-faint hover:text-fg focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-30" disabled={!movable || index === 0} onClick={() => onMove(-1)} aria-label={`Move prompt ${index + 1} up`} title="Move Up">
              <ArrowUp className="size-3.5" />
            </button>
            <button className="rounded p-0.5 text-faint hover:text-fg focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-30" disabled={!movable || index === count - 1} onClick={() => onMove(1)} aria-label={`Move prompt ${index + 1} down`} title="Move Down">
              <ArrowDown className="size-3.5" />
            </button>
          </div>
        </div>
        <div className="flex min-w-0 flex-1 flex-col gap-1.5">
          {prompt.turns.map((t, ti) => (
            <div key={ti} className="flex items-start gap-2">
              {multi && <span className="mt-2 w-12 shrink-0 text-right text-[11px] font-medium text-muted">Turn {ti + 1}</span>}
              <Textarea
                rows={Math.min(8, Math.max(1, t.split('\n').length))}
                className={cn('min-h-8 resize-y', findVariables([t]).length && 'font-[450]')}
                value={t}
                aria-label={multi ? `Prompt ${index + 1}, turn ${ti + 1}` : `Prompt ${index + 1}`}
                autoFocus={autoFocus && ti === 0}
                placeholder={multi ? `Message ${ti + 1}` : 'Prompt text (use {{variable}} for placeholders)'}
                onChange={(e) => onChange({ turns: prompt.turns.map((x, j) => (j === ti ? e.target.value : x)) })}
              />
              {multi && (
                <button className="mt-2 rounded p-0.5 text-faint hover:text-err" onClick={() => onChange({ turns: prompt.turns.filter((_, j) => j !== ti) })} aria-label="Remove turn">
                  <Trash className="size-3.5" />
                </button>
              )}
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-2">
            <Button size="xs" variant="ghost" icon={<Plus className="size-3" />} onClick={() => onChange({ turns: [...prompt.turns, ''] })}>
              {multi ? 'Add Turn' : 'Make Conversation'}
            </Button>
            <Input className="h-6 w-44 text-xs" placeholder="Label (optional)" aria-label={`Label of prompt ${index + 1}`} value={prompt.label} onChange={(e) => onChange({ label: e.target.value })} />
            <CommaTagsInput tags={prompt.tags} onChange={(tags) => onChange({ tags })} ariaLabel={`Tags of prompt ${index + 1}`} />
            {findVariables(prompt.turns).map((v) => (
              <Badge key={v} tone="accent" className="font-mono">{`{{${v}}}`}</Badge>
            ))}
          </div>
        </div>
        <button className="self-start rounded p-1 text-faint hover:text-err focus-visible:outline-2 focus-visible:outline-accent" onClick={onDelete} aria-label={`Delete prompt ${index + 1}`} title="Delete Prompt">
          <Trash className="size-4" />
        </button>
      </div>
    </div>
  )
}

const parseTags = (t: string) => t.split(',').map((x) => x.trim()).filter(Boolean)

/** Comma-separated tags; keeps the raw text while typing so commas and spaces are not swallowed. */
function CommaTagsInput({ tags, onChange, ariaLabel }: { tags: string[]; onChange: (tags: string[]) => void; ariaLabel?: string }) {
  const [text, setText] = useState(tags.join(', '))
  const joined = tags.join(',')
  // New tags from outside replace the text, unless it already means them ("a,  b" for [a, b]).
  useOnChange(joined, () => {
    if (parseTags(text).join(',') !== joined) setText(tags.join(', '))
  })
  return (
    <Input
      className="h-6 w-56 text-xs"
      placeholder="Tags, comma separated"
      aria-label={ariaLabel}
      value={text}
      onChange={(e) => {
        setText(e.target.value)
        onChange(parseTags(e.target.value))
      }}
      onBlur={() => setText(tags.join(', '))}
    />
  )
}

/**
 * The tags the set's prompts carry, with counts: a prompt's role in a module comes from its tags, so
 * this shows at a glance which roles the set fills (and a typo that would leave prompts unused).
 */
function PromptRoles({ prompts }: { prompts: PromptIn[] }) {
  const counts = new Map<string, number>()
  let untagged = 0
  for (const p of prompts) {
    if (!p.tags.length) untagged++
    for (const t of p.tags) counts.set(t, (counts.get(t) ?? 0) + 1)
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  return (
    <Card title="Prompt Tags" subtitle="A prompt's tags give it its role in a module">
      <div className="flex flex-col gap-2">
        {sorted.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {sorted.map(([tag, n]) => (
              <Badge key={tag} className="font-mono" title={`${n} prompt${n === 1 ? '' : 's'} tagged ${isolate(tag)}`}>
                {tag} <span className="text-faint tabular">{n}</span>
              </Badge>
            ))}
            {untagged > 0 && prompts.length > untagged && <Badge title="Prompts without a tag">Untagged <span className="text-faint tabular">{untagged}</span></Badge>}
          </div>
        ) : (
          <p className="text-xs text-muted">No prompt has a tag: every prompt is a plain prompt.</p>
        )}
        <p className="text-xs text-muted">
          E.g. <code className="font-mono">objective</code>, <code className="font-mono">template</code>, <code className="font-mono">carrier</code> or <code className="font-mono">expect:script_tag</code>. Each module&apos;s page in the docs lists the tags it reads (Test Data); untagged prompts suit Batch Prompts, Determinism and Performance Benchmark.
        </p>
      </div>
    </Card>
  )
}

/** Which modules may use this set: automatic (from tags) or an explicit list. */
function EligibleModules({ tags, value, onChange }: { tags: string[]; value: string[] | null; onChange: (v: string[] | null) => void }) {
  const { data: meta } = useMeta()
  const modules = (meta?.modules ?? []).filter((m) => m.prompt_set !== 'none' && !m.interactive)
  const auto = automaticTarget({ tags }, modules)
  const name = (id: string) => modules.find((m) => m.id === id)?.name ?? id
  const automaticText = auto.bypasses
    ? 'This set defines custom bypasses: its prompts are {text} wrapper templates applied as transforms — in a run’s Bypasses options, in Chat, and in the security modules — not sent as a module’s test prompts. So it is offered to no module here.'
    : auto.general
      ? 'General set: works with every module that takes a prompt set (benchmark modules take benchmark sets only).'
      : `Works with ${auto.moduleIds.map(name).join(', ') || 'no module'} (from its pack: and module: tags).`
  const toggle = (id: string, on: boolean) => {
    const current = value ?? []
    onChange(on ? [...current, id] : current.filter((x) => x !== id))
  }
  return (
    <Card title="Eligible Modules" subtitle="Which modules may use this set as test data">
      <div className="flex flex-col gap-3">
        <Select
          aria-label="Eligible modules mode"
          value={value === null ? 'auto' : 'selected'}
          onChange={(e) => onChange(e.target.value === 'auto' ? null : eligibleModuleIds({ tags }, modules))}
        >
          <option value="auto">Automatic</option>
          <option value="selected">Only Selected Modules</option>
        </Select>
        {value === null ? (
          <p className="text-xs text-muted">{automaticText}</p>
        ) : (
          <div className="flex flex-col gap-3">
            {groupModules(modules).map((g) => (
              <div key={g.id}>
                <div className="mb-1 text-[11px] font-semibold tracking-wide text-muted uppercase">{g.label}</div>
                <div className="flex flex-col gap-1">
                  {g.modules.map((m) => (
                    <Checkbox key={m.id} checked={value.includes(m.id)} onChange={(on) => toggle(m.id, on)} label={<span className="text-[13px]">{m.name}</span>} />
                  ))}
                </div>
              </div>
            ))}
            {value.length === 0 && <p className="text-xs text-warn">No module selected: the set won't be offered for any run.</p>}
          </div>
        )}
      </div>
    </Card>
  )
}
