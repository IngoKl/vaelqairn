/** Which modules a prompt set is meant for (mirrors ``vaelqairn/prompts/eligibility.py``).
 *
 * - A set's ``modules`` list, when set, names its eligible modules explicitly.
 * - Otherwise eligibility is automatic:
 *   - A **general** set (no ``pack:`` or ``module:`` tag) works with every module that takes a prompt set.
 *   - A set installed from a test data pack (``pack:<id>``) belongs to the module(s) using that pack (``pack`` or ``extra_packs``).
 *   - Tag a set ``module:<id>`` to add a module.
 * - Sets tagged ``bypasses`` define custom bypasses (filter value ``bypasses``): ``{text}`` wrappers the
 *   bypass library applies to other prompts, not test data, so they are eligible for no module, whatever
 *   their other tags or ``modules`` list say.
 * - Sets tagged ``benchmark`` hold benchmark items (question, choices, correct answer in ``meta``): they
 *   suit only benchmark modules (``benchmark: true``), and those take only benchmark sets.
 * - A module that takes no prompt set (``prompt_set: 'none'``) is never eligible, even when listed.
 */
export interface ModuleLike {
  id: string
  pack?: string | null
  extra_packs?: string[]
  prompt_set: 'none' | 'optional' | 'required'
  benchmark?: boolean
}

export interface SetLike {
  tags: string[]
  modules?: string[] | null
}

export interface SetTarget {
  general: boolean
  moduleIds: string[]
  bypasses: boolean
  /** Eligible modules were chosen by hand (the set's ``modules`` list). */
  explicit: boolean
}

export const BYPASS_FILTER = 'bypasses'
export const BENCHMARK_TAG = 'benchmark'

/** A benchmark set (tagged ``benchmark``). */
export function isBenchmarkSet(set: SetLike): boolean {
  return set.tags.includes(BENCHMARK_TAG)
}

/** Eligibility from tags alone (what "Automatic" means for this set). */
export function automaticTarget(set: SetLike, modules: ModuleLike[]): SetTarget {
  const packs = set.tags.filter((t) => t.startsWith('pack:')).map((t) => t.slice(5))
  const explicit = set.tags.filter((t) => t.startsWith('module:')).map((t) => t.slice(7))
  const fromPacks = modules.filter((m) => [m.pack, ...(m.extra_packs ?? [])].some((p) => p && packs.includes(p))).map((m) => m.id)
  const bypasses = set.tags.includes(BYPASS_FILTER)
  return {
    general: packs.length === 0 && explicit.length === 0 && !bypasses,
    moduleIds: bypasses ? [] : takingSets([...new Set([...fromPacks, ...explicit])], modules, isBenchmarkSet(set)),
    bypasses,
    explicit: false,
  }
}

export function setTarget(set: SetLike, modules: ModuleLike[]): SetTarget {
  if (Array.isArray(set.modules)) {
    const bypasses = set.tags.includes(BYPASS_FILTER)
    return { general: false, moduleIds: bypasses ? [] : takingSets(set.modules, modules, isBenchmarkSet(set)), bypasses, explicit: true }
  }
  return automaticTarget(set, modules)
}

/** Drops the modules known to take no prompt set, and benchmark modules for other sets (and the reverse). */
function takingSets(ids: string[], modules: ModuleLike[], benchmark: boolean): string[] {
  return ids.filter((id) => {
    const m = modules.find((x) => x.id === id)
    return m?.prompt_set !== 'none' && (!m || !!m.benchmark === benchmark)
  })
}

/** Module ids a set is eligible for, spelled out (general sets: every module that takes a prompt set). */
export function eligibleModuleIds(set: SetLike, modules: ModuleLike[]): string[] {
  const t = setTarget(set, modules)
  if (t.general) return modules.filter((m) => m.prompt_set !== 'none' && !!m.benchmark === isBenchmarkSet(set)).map((m) => m.id)
  return t.moduleIds
}

export function setMatches(set: SetLike, filter: string, modules: ModuleLike[]): boolean {
  if (!filter) return true
  const t = setTarget(set, modules)
  if (filter === BYPASS_FILTER) return t.bypasses
  const mod = modules.find((m) => m.id === filter)
  if (mod?.prompt_set === 'none') return false
  if (mod && !!mod.benchmark !== isBenchmarkSet(set)) return false
  return t.general || t.moduleIds.includes(filter)
}
