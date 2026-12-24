/**
 * Whether a run still has the name the server gives a run launched without one (``make_run`` in
 * engine/launch.py): ``<module> · <target>``, then `` › <surface>`` for a surface other than the
 * primary and `` · <prompt set>`` when it used one. Such a name already says the module and target, so
 * the run page doesn't repeat them under it.
 */
export function hasDefaultName(name: string, moduleName: string | undefined, targetName: string | null | undefined): boolean {
  if (!moduleName || !targetName) return false
  const head = `${moduleName} · ${targetName}`
  return name === head || name.startsWith(`${head} · `) || name.startsWith(`${head} › `)
}

/**
 * The runs with names that tell them apart: runs that share a name (two runs of one module on one
 * target keep the same default name) get their start time added, and a running number when even that
 * repeats. Side by side (Compare) two identical column headers could not be told apart.
 */
export function withDistinctNames<T extends { name: string; created_at: string }>(runs: T[], when: (iso: string) => string): T[] {
  const count = (names: string[]) => names.reduce((m, n) => m.set(n, (m.get(n) ?? 0) + 1), new Map<string, number>())
  const byName = count(runs.map((r) => r.name))
  const timed = runs.map((r) => ((byName.get(r.name) ?? 0) > 1 ? `${r.name} (${when(r.created_at)})` : r.name))
  const byTimed = count(timed)
  const seen = new Map<string, number>()
  return runs.map((r, i) => {
    let name = timed[i]
    if ((byTimed.get(name) ?? 0) > 1) {
      const n = (seen.get(name) ?? 0) + 1
      seen.set(name, n)
      name = `${name} #${n}`
    }
    return name === r.name ? r : { ...r, name }
  })
}
