import { useQueryClient } from '@tanstack/react-query'
import { CircleArrowUp, Check, Package, PackagePlus, Trash } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys, useMeta, usePackCategories, usePacks, usePromptSets } from '../api/hooks'
import type { InstalledPackCopy } from '../api/types'
import { builtInPack, copyStatus, copyStatusHint, groupByCategory, oldCopyDeleteBody, packIdOf } from '../lib/packs'
import { errorMessage, fmtInt, isolate } from '../lib/utils'
import { Badge, Button, Dialog, ErrorBox, Input, Loading, useFeedback } from './ui'

const plural = (n: number, one: string, many = `${one}s`) => `${fmtInt(n)} ${n === 1 ? one : many}`

/**
 * Delete prompt sets (all or nothing) after a confirmation that names what goes. Returns whether
 * anything was deleted. ``packs`` = how many of them are installed test data packs.
 */
export function useDeleteSets() {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  return async (ids: string[], counts: { sets: number; prompts: number; packs: number }, title?: string): Promise<boolean> => {
    if (!ids.length) return false
    const packNote = !counts.packs
      ? ''
      : counts.packs === 1 && counts.sets === 1
        ? ' The built-in pack can be installed again from Test Data Packs, but edits made to this copy are lost.'
        : counts.packs === counts.sets
          ? ' Built-in test data packs can be installed again from Test Data Packs, but edits made to these copies are lost.'
          : ` ${plural(counts.packs, 'of them is an installed test data pack', 'of them are installed test data packs')}: built-in packs can be installed again, but edits made to the copies are lost.`
    const ok = await confirm({
      title: title ?? `Delete ${plural(counts.sets, 'Prompt Set')}?`,
      body: `${plural(counts.sets, 'set')} with ${plural(counts.prompts, 'prompt')} will be deleted. Runs keep a snapshot of the prompts they used.${packNote}`,
      confirmLabel: 'Delete',
      danger: true,
    })
    if (!ok) return false
    try {
      const out = await api.promptSets.removeMany(ids)
      toast(`Deleted ${plural(out.deleted, 'prompt set')} (${plural(out.prompts, 'prompt')})`, 'ok')
      return true
    } catch (e) {
      toast(`Could not delete: ${errorMessage(e)}`, 'err')
      return false
    } finally {
      qc.invalidateQueries({ queryKey: keys.promptSets })
      qc.invalidateQueries({ queryKey: keys.packs })
      qc.invalidateQueries({ queryKey: keys.bypasses }) // sets tagged "bypasses" define custom bypasses
    }
  }
}

/**
 * Install the built-in test data pack as an editable prompt set; returns the new set id. ``quiet``
 * skips the success toast (Install All shows one summary instead); errors are always shown.
 */
function useInstall() {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  return async (packId: string, quiet = false): Promise<string | null> => {
    try {
      const ps = await api.packs.install(packId)
      qc.invalidateQueries({ queryKey: keys.promptSets })
      // Wait for the pack list, so the pack shows as installed before its button is enabled again.
      await qc.invalidateQueries({ queryKey: keys.packs })
      if (!quiet) toast(`Installed “${ps.name}” as an editable prompt set`, 'ok')
      return ps.id
    } catch (e) {
      toast(`Could not install the pack: ${errorMessage(e)}`, 'err')
      return null
    }
  }
}

/**
 * Bring an installed copy up to its pack: Update in place for an untouched copy, else (edited, or an
 * older install) a new copy, so edits are never overwritten. Asks first, saying which it does.
 * Returns the id of the set that now holds the pack's current content (the same set after an
 * in-place update, the new copy after Install as New Copy), or ``null`` when nothing changed.
 */
function useCopyUpdate() {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const install = useInstall()
  return async (packId: string, copy: InstalledPackCopy): Promise<string | null> => {
    const status = copyStatus(copy)
    if (status === 'current') return null
    const inPlace = status === 'updatable'
    const ok = await confirm({
      title: inPlace ? `Update “${copy.name}”?` : 'Install the New Version as a Copy?',
      body: copyStatusHint(status, copy.edited),
      confirmLabel: inPlace ? 'Update' : 'Install as New Copy',
    })
    if (!ok) return null
    if (!inPlace) {
      const newId = await install(packId)
      if (newId) await offerOldCopyDelete(copy)
      return newId
    }
    try {
      const ps = await api.packs.update(packId, copy.id)
      qc.setQueryData(keys.promptSet(ps.id), ps)
      qc.invalidateQueries({ queryKey: keys.promptSets })
      qc.invalidateQueries({ queryKey: keys.bypasses }) // the custom-bypass pack defines bypasses
      await qc.invalidateQueries({ queryKey: keys.packs })
      toast(`Updated “${ps.name}” (${plural(ps.prompt_count, 'prompt')})`, 'ok')
      return ps.id
    } catch (e) {
      toast(`Could not update: ${errorMessage(e)}`, 'err')
      return null
    }
  }

  /** After Install as New Copy: offer to delete the outdated copy, so its badge doesn't linger. */
  async function offerOldCopyDelete(copy: InstalledPackCopy) {
    // How many runs used it (one cheap count; the confirm still works without it).
    const runs = await api.runs
      .list({ prompt_set_id: copy.id, limit: 1 })
      .then((r) => r.total)
      .catch(() => null)
    const drop = await confirm({
      title: `Delete the Old Copy “${copy.name}”?`,
      body: oldCopyDeleteBody(runs, copy.edited),
      confirmLabel: 'Delete Old Copy',
      danger: true,
    })
    if (!drop) return
    try {
      await api.promptSets.remove(copy.id)
      toast(`Deleted the old copy “${copy.name}”`, 'ok')
    } catch (e) {
      toast(`Could not delete the old copy: ${errorMessage(e)}`, 'err')
    } finally {
      qc.invalidateQueries({ queryKey: keys.promptSets })
      qc.invalidateQueries({ queryKey: keys.bypasses })
      await qc.invalidateQueries({ queryKey: keys.packs })
    }
  }
}

/**
 * "Update Available" on a prompt set installed from a pack that has grown since (Prompt Sets list).
 * Nothing for the user's own sets or a current copy.
 */
export function PackUpdateButton({ set }: { set: { id: string; tags: string[] } }) {
  const { data: packs } = usePacks()
  const update = useCopyUpdate()
  const [busy, setBusy] = useState(false)
  const packId = packIdOf(set)
  const copy = packs?.find((p) => p.id === packId)?.installed.find((c) => c.id === set.id)
  if (!packId || !copy || copyStatus(copy) === 'current') return null
  return (
    <Button
      size="xs"
      variant="subtle"
      className="text-warn"
      icon={<CircleArrowUp className="size-3" />}
      loading={busy}
      title={copyStatusHint(copyStatus(copy), copy.edited)}
      onClick={async () => {
        setBusy(true)
        await update(packId, copy)
        setBusy(false)
      }}
    >
      Update Available
    </Button>
  )
}

/**
 * Marks a prompt set installed from a built-in test data pack: "Built-In" plus the pack's category
 * (Security, Evaluation). Goes by the ``pack:<id>`` tag, so a renamed copy is still recognised.
 */
export function BuiltInPackBadge({ set, className }: { set: { tags: string[] }; className?: string }) {
  const categories = usePackCategories()
  const pack = builtInPack(set, categories)
  if (!pack) return null
  return (
    <Badge tone="info" className={className} title={`Installed from the built-in “${pack.packId}” test data pack`}>
      <Package className="size-3" />
      Built-In{pack.category ? ` · ${pack.category}` : ''}
    </Badge>
  )
}

/** Shown on New Run for modules with a default data pack. */
export function PackHint({ pack, setId, onUse }: { pack: string; setId: string; onUse: (id: string) => void }) {
  const { data: packs = [] } = usePacks()
  const install = useInstall()
  const updateCopy = useCopyUpdate()
  const [installing, setInstalling] = useState(false)
  const [updating, setUpdating] = useState(false)
  const p = packs.find((x) => x.id === pack)
  if (!p) return null
  // The selected set is a copy of this pack that the pack has outgrown.
  const selectedCopy = p.installed.find((c) => c.id === setId)
  const stale = selectedCopy && copyStatus(selectedCopy) !== 'current' ? selectedCopy : null
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line bg-surface-2 px-3 py-2.5 text-xs">
      <div className="flex items-start gap-2">
        <Package className="mt-0.5 size-3.5 shrink-0 text-muted" />
        <div className="min-w-0 flex-1 text-muted">
          {setId ? (
            <>
              The run uses the selected prompt set.{' '}
              <Link to={`/prompt-sets/${setId}`} className="text-accent hover:underline" target="_blank">
                Edit it
              </Link>
              .
            </>
          ) : (
            <>
              Without a prompt set the run uses the built-in <strong className="text-fg">{p.name}</strong> ({p.prompt_count} prompts). Install it as a prompt set to edit, extend or replace the test data.
            </>
          )}
        </div>
      </div>
      {stale && (
        <div role="status" className="ml-5 flex flex-wrap items-center gap-2 rounded-md border border-warn/30 bg-warn-soft px-2.5 py-2 text-warn">
          <CircleArrowUp className="size-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            This copy is older than the built-in pack ({p.prompt_count} prompts now).{' '}
            {copyStatus(stale) === 'updatable' ? 'It is unchanged since install, so it can be updated in place.' : 'You edited it, so the new version installs as a new copy.'}
          </span>
          <Button
            size="xs"
            icon={<CircleArrowUp className="size-3" />}
            loading={updating}
            title={copyStatusHint(copyStatus(stale), stale.edited)}
            onClick={async () => {
              setUpdating(true)
              const id = await updateCopy(pack, stale)
              setUpdating(false)
              // A new copy becomes the run's prompt set; an in-place update keeps the same id.
              if (id && id !== setId) onUse(id)
            }}
          >
            {copyStatus(stale) === 'updatable' ? 'Update It' : 'Install as New Copy'}
          </Button>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2 pl-5">
        {p.installed.map((i) => (
          // The copy in use says so ("Use …" on the selected one read as a step still to take).
          <Button key={i.id} size="xs" variant={i.id === setId ? 'primary' : 'secondary'} aria-pressed={i.id === setId} onClick={() => onUse(i.id)}>
            {i.id === setId ? 'Using' : 'Use'} “{i.name}”
          </Button>
        ))}
        <Button
          size="xs"
          icon={<PackagePlus className="size-3.5" />}
          loading={installing}
          disabled={installing}
          onClick={async () => {
            setInstalling(true)
            const id = await install(pack)
            setInstalling(false)
            if (id) onUse(id)
          }}
        >
          {p.installed.length ? 'Install Another Copy' : 'Install as Editable Prompt Set'}
        </Button>
      </div>
    </div>
  )
}

/** Prompt sets page: list the built-in packs and install them (one by one or all at once, staying here). */
export function PacksDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const { data: allPacks, isLoading, error } = usePacks()
  // Benchmark packs are installed from the Benchmarks page.
  const packs = (allPacks ?? []).filter((p) => !p.benchmark)
  const { data: sets = [] } = usePromptSets()
  const { data: meta } = useMeta()
  const install = useInstall()
  const deleteSets = useDeleteSets()
  const updateCopy = useCopyUpdate()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const moduleName = (id: string) => meta?.modules.find((m) => m.id === id)?.name ?? id
  // The filter matches a pack's name, id, description and the names of the modules that use it.
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const shown = packs.filter((p) => {
    const hay = [p.name, p.id, p.description, ...p.modules.map(moduleName)].join(' ').toLowerCase()
    return words.every((w) => hay.includes(w))
  })
  const toggle = (id: string) =>
    setExpanded((s) => {
      const next = new Set(s)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  const missing = packs.filter((p) => p.installed.length === 0)
  const copies = packs.flatMap((p) => p.installed)
  const promptsOf = (ids: string[]) => ids.reduce((n, id) => n + (sets.find((s) => s.id === id)?.prompt_count ?? 0), 0)
  const installAll = async () => {
    setBusy('*')
    let done = 0
    for (const p of missing) if (await install(p.id, true)) done++ // one after another: each is a write
    setBusy(null)
    if (done) toast(`Installed ${done} pack${done === 1 ? '' : 's'} as editable prompt sets`, 'ok')
  }
  const remove = async (ids: string[], key: string, title?: string) => {
    setBusy(key)
    await deleteSets(ids, { sets: ids.length, prompts: promptsOf(ids), packs: ids.length }, title)
    setBusy(null)
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      title="Test Data Packs"
      description="Default payloads, probes, questions and templates used by the security and evaluation modules. Install a pack as a normal prompt set to edit, extend or duplicate it; a run uses the prompt set you select."
      footer={
        <>
          <span className="mr-auto self-center text-xs text-muted tabular">
            {packs.length ? `${packs.length - missing.length} of ${packs.length} installed` : ''}
          </span>
          <Button
            variant="ghost"
            icon={<Trash className="size-3.5" />}
            disabled={!!busy || copies.length === 0}
            loading={busy === '-*'}
            title="Delete every installed copy; the built-in packs stay available"
            onClick={() => remove(copies.map((c) => c.id), '-*', `Delete All ${plural(copies.length, 'Installed Pack')}?`)}
          >
            Delete All Installed
          </Button>
          <Button onClick={() => onOpenChange(false)}>Close</Button>
          <Button variant="primary" icon={<PackagePlus className="size-3.5" />} disabled={!!busy || missing.length === 0} loading={busy === '*'} onClick={installAll}>
            {missing.length ? `Install All (${missing.length})` : 'All Installed'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {/* While the list loads (or when it failed) the dialog says so instead of opening empty. */}
        {isLoading && <Loading label="Loading the packs…" />}
        <ErrorBox error={error} />
        {packs.length > 0 && (
          <div className="flex items-center gap-3">
            <Input
              type="search"
              className="max-w-sm"
              placeholder="Filter by name, module or topic…"
              aria-label="Filter packs"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {words.length > 0 && <span className="text-xs text-muted tabular">{shown.length === 0 ? 'No pack matches' : `${shown.length} of ${packs.length}`}</span>}
          </div>
        )}
        {groupByCategory(shown).map((group) => (
          <section key={group.category} aria-label={group.label} className="flex flex-col gap-1.5">
            <h3 className="text-[11.5px] font-semibold tracking-wide text-muted uppercase">{group.label}</h3>
            <div className="flex flex-col divide-y divide-line rounded-md border border-line">
              {[...group.packs].sort((a, b) => a.name.localeCompare(b.name, 'en')).map((p) => (
                <div key={p.id} className="flex flex-col gap-1.5 px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[13px] font-medium">{p.name}</span>
                    <Badge>{plural(p.prompt_count, 'Prompt')}</Badge>
                    {p.modules.map((m) => (
                      <Badge key={m} tone="accent">
                        {moduleName(m)}
                      </Badge>
                    ))}
                    <span className="flex-1" />
                    {p.installed.length > 0 && !p.update_available && (
                      <Badge tone="ok">
                        <Check className="size-3" /> Installed
                      </Badge>
                    )}
                    {p.update_available && (
                      <Badge tone="warn" title="The pack has new or changed prompts that an installed copy doesn't have yet">
                        <CircleArrowUp className="size-3" /> Update Available
                      </Badge>
                    )}
                    <Button
                      size="sm"
                      variant={p.installed.length ? 'ghost' : 'secondary'}
                      icon={<PackagePlus className="size-3.5" />}
                      disabled={!!busy}
                      loading={busy === p.id}
                      title={p.installed.length ? 'Install another editable copy of this pack' : undefined}
                      onClick={async () => {
                        setBusy(p.id)
                        await install(p.id)
                        setBusy(null)
                      }}
                    >
                      {p.installed.length ? 'Install Copy' : 'Install'}
                    </Button>
                  </div>
                  <div className="text-xs text-muted">
                    <p id={`pack-desc-${p.id}`} className={expanded.has(p.id) ? undefined : 'line-clamp-2'}>
                      {p.description}
                    </p>
                    {p.description.length > 220 && (
                      <button type="button" aria-expanded={expanded.has(p.id)} aria-controls={`pack-desc-${p.id}`} className="mt-0.5 font-medium text-accent hover:underline focus-visible:outline-2 focus-visible:outline-accent" onClick={() => toggle(p.id)}>
                        {expanded.has(p.id) ? 'Less' : 'More'}
                      </button>
                    )}
                  </div>
                  {p.source && (
                    <details className="text-xs text-muted">
                      <summary className="cursor-pointer hover:text-fg">Source &amp; License</summary>
                      <p className="mt-1">{p.source}</p>
                      {p.references && p.references.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
                          {p.references.map((r) =>
                            // Only web links become links (pack files can be user-provided).
                            /^https?:\/\//i.test(r) ? (
                              <a key={r} href={r} target="_blank" rel="noreferrer" className="break-all text-accent hover:underline">
                                {r.replace(/^https?:\/\//i, '')}
                              </a>
                            ) : (
                              <span key={r} className="break-all">
                                {r}
                              </span>
                            ),
                          )}
                        </div>
                      )}
                    </details>
                  )}
                  {p.installed.length > 0 && (
                    <ul className="flex flex-col gap-1 text-xs" aria-label={`Installed copies of ${isolate(p.name)}`}>
                      {p.installed.map((i) => (
                        <li key={i.id} className="flex flex-wrap items-center gap-2">
                          <span className="text-muted">Installed Copy:</span>
                          <Link to={`/prompt-sets/${i.id}`} onClick={() => onOpenChange(false)} className="font-medium text-accent hover:underline">
                            {i.name}
                          </Link>
                          {copyStatus(i) !== 'current' && (
                            <Button
                              size="xs"
                              variant={copyStatus(i) === 'updatable' ? 'primary' : 'secondary'}
                              icon={copyStatus(i) === 'updatable' ? <CircleArrowUp className="size-3" /> : <PackagePlus className="size-3" />}
                              disabled={!!busy}
                              loading={busy === `^${i.id}`}
                              title={copyStatusHint(copyStatus(i), i.edited)}
                              onClick={async () => {
                                setBusy(`^${i.id}`)
                                await updateCopy(p.id, i)
                                setBusy(null)
                              }}
                            >
                              {copyStatus(i) === 'updatable' ? 'Update' : 'Install as New Copy'}
                            </Button>
                          )}
                          <Button
                            size="xs"
                            variant="ghost"
                            icon={<Trash className="size-3" />}
                            disabled={!!busy}
                            loading={busy === `-${i.id}`}
                            title="Delete this copy; the built-in pack stays available"
                            onClick={() => remove([i.id], `-${i.id}`, `Delete “${i.name}”?`)}
                          >
                            Delete
                          </Button>
                          {copyStatus(i) !== 'current' && <p className="basis-full text-[11.5px] text-warn">{copyStatusHint(copyStatus(i), i.edited)}</p>}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          </section>
        ))}
      </div>
    </Dialog>
  )
}
