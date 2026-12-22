/**
 * Prompt-set selection on the Prompt Sets page (bulk delete) and grouping in the Test Data Packs
 * dialog. Pure helpers, so they can be tested without rendering.
 */

interface SetLike { id: string; tags: string[]; prompt_count: number }

/** A set installed from a built-in test data pack (tagged ``pack:<id>``); it can be installed again. */
export function isInstalledPack(set: Pick<SetLike, 'tags'>): boolean {
  return set.tags.some((t) => t.startsWith('pack:'))
}

/** The built-in pack a set was installed from (its ``pack:<id>`` tag), or ``null`` for the user's own sets. */
export function packIdOf(set: Pick<SetLike, 'tags'>): string | null {
  const tag = set.tags.find((t) => t.startsWith('pack:'))
  return tag ? tag.slice('pack:'.length) || null : null
}

/**
 * How a set is marked in lists and pickers: ``{ category }`` (e.g. "Security") for a set installed
 * from a built-in pack, ``null`` for the user's own sets. It goes by the ``pack:<id>`` tag and the
 * pack's category (``GET /api/packs``), never by the set's name. ``category`` is ``null`` while the
 * packs are loading or when the pack is no longer shipped.
 */
export function builtInPack(set: Pick<SetLike, 'tags'>, categories: ReadonlyMap<string, string | undefined>): { packId: string; category: string | null } | null {
  const packId = packIdOf(set)
  if (!packId) return null
  const category = categories.get(packId)
  return { packId, category: category ? categoryLabel(category) : null }
}

/** The text of a set in a native ``<select>`` (which cannot show badges): "Name (Built-In · Security)". */
export function setOptionLabel(set: Pick<SetLike, 'tags'> & { name: string }, categories: ReadonlyMap<string, string | undefined>, extra?: string): string {
  const pack = builtInPack(set, categories)
  const marks = [pack ? ['Built-In', pack.category].filter(Boolean).join(' · ') : null, extra].filter(Boolean)
  return marks.length ? `${set.name} (${marks.join(', ')})` : set.name
}

export type QuickSelect = 'packs' | 'mine'

/** Ids for a quick selection among the given (visible) sets: installed packs, or the user's own sets. */
export function quickSelectIds(sets: SetLike[], kind: QuickSelect): string[] {
  return sets.filter((s) => isInstalledPack(s) === (kind === 'packs')).map((s) => s.id)
}

/** Toggle one id in a selection (a new set; the old one is left untouched). */
export function toggleId(selected: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(selected)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  return next
}

/** Select all visible ids, or clear them when all of them are selected already. */
export function toggleAll(selected: ReadonlySet<string>, visibleIds: string[]): Set<string> {
  const allOn = visibleIds.length > 0 && visibleIds.every((id) => selected.has(id))
  const next = new Set(selected)
  for (const id of visibleIds) {
    if (allOn) next.delete(id)
    else next.add(id)
  }
  return next
}

/** What a deletion of the selected sets among ``sets`` covers, for the confirmation text. */
export function selectionCounts(sets: SetLike[], selected: ReadonlySet<string>): { sets: number; prompts: number; packs: number } {
  const chosen = sets.filter((s) => selected.has(s.id))
  return {
    sets: chosen.length,
    prompts: chosen.reduce((n, s) => n + s.prompt_count, 0),
    packs: chosen.filter(isInstalledPack).length,
  }
}

const CATEGORY_ORDER = ['security', 'evaluation']

/** Headline-cased label for a pack category (its folder name): "security" → "Security". */
export function categoryLabel(category: string | undefined | null): string {
  const c = (category ?? '').trim()
  if (!c) return 'Other'
  return c
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(' ')
}

/** Packs grouped by category: Security, then Evaluation, then any others alphabetically. */
export function groupByCategory<P extends { category?: string | null }>(packs: P[]): { category: string; label: string; packs: P[] }[] {
  const groups = new Map<string, P[]>()
  for (const p of packs) {
    const key = (p.category ?? '').trim().toLowerCase()
    groups.set(key, [...(groups.get(key) ?? []), p])
  }
  const rank = (c: string) => {
    const i = CATEGORY_ORDER.indexOf(c)
    return i < 0 ? CATEGORY_ORDER.length + (c ? 0 : 1) : i
  }
  return [...groups.entries()]
    .sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b))
    .map(([category, list]) => ({ category, label: categoryLabel(category), packs: list }))
}

/** Where an installed pack copy stands (``GET /api/packs``), as the Test Data Packs dialog and the Prompt Sets list show it. */
export type CopyStatus =
  /** Same content as the pack. */
  | 'current'
  /** Untouched since install and the pack has grown: Update replaces its content in place. */
  | 'updatable'
  /** The pack has grown, but the copy was edited (or may have been): install a new copy, never overwrite. */
  | 'edited'

export function copyStatus(copy: { update_available?: boolean; updatable?: boolean }): CopyStatus {
  if (!copy.update_available) return 'current'
  return copy.updatable ? 'updatable' : 'edited'
}

/** The one-line explanation next to an "Update Available" badge. */
export function copyStatusHint(status: CopyStatus, edited: boolean | null | undefined): string {
  if (status === 'updatable') return 'The pack has new or changed prompts. This copy is unchanged since you installed it, so Update replaces its prompts in place (same set, so runs and links stay valid; its name, tags and modules stay).'
  if (status === 'edited')
    return edited === null || edited === undefined
      ? 'The pack has new or changed prompts. This copy was installed by an older version, so edits can’t be ruled out: install the new version as a new copy; this one stays as it is.'
      : 'The pack has new or changed prompts, but you edited this copy: install the new version as a new copy so your edits are kept.'
  return ''
}

/**
 * What deleting the old copy after "Install as New Copy" means: how many runs used it (they keep a
 * snapshot of what they sent) and, for an edited copy, that its edits go with it. ``runs`` is
 * ``null`` when the count could not be fetched.
 */
export function oldCopyDeleteBody(runs: number | null, edited: boolean | null | undefined): string {
  const used =
    runs === null
      ? 'Runs that used it keep a snapshot of the prompts they sent.'
      : runs === 0
        ? 'No run has used it.'
        : `${runs} run${runs === 1 ? '' : 's'} used it; they keep a snapshot of the prompts they sent.`
  const edits = edited === false ? '' : edited ? ' Your edits in it are lost.' : ' Any edits you made in it are lost.'
  return `The new version is installed as its own prompt set. Delete the old copy so it doesn't linger with an outdated badge? ${used}${edits} Keep it if you still want it.`
}
