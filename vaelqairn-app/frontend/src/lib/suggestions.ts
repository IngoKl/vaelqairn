/**
 * Suggested findings, grouped to one per problem by the server (``GET /findings/-/suggestions``):
 * what the views need to read out of the groups. Pure.
 */
import type { Run, SuggestionGroup } from '../api/types'

/** The group that holds suggestion ``key`` of a run; ``undefined`` once a finding records it. */
export function groupOf(groups: SuggestionGroup[], runId: string, key: string): SuggestionGroup | undefined {
  return groups.find((g) => g.members.some((m) => m.run_id === runId && m.key === key))
}

/** The runs behind a group, one entry each, in the group's order. */
export function groupRuns(group: SuggestionGroup): { id: string; name: string; module: string; moduleName: string }[] {
  const runs = new Map(group.members.map((m) => [m.run_id, { id: m.run_id, name: m.run_name, module: m.module, moduleName: m.module_name }]))
  return [...runs.values()]
}

/** A group's runs by module, in the group's order: several runs of one module (a retest) read as one name. */
export function groupRunsByModule(group: SuggestionGroup): ReturnType<typeof groupRuns>[] {
  const out = new Map<string, ReturnType<typeof groupRuns>>()
  for (const r of groupRuns(group)) out.set(r.module, [...(out.get(r.module) ?? []), r])
  return [...out.values()]
}

/** The group to show once ``id`` is decided: the one after it, else the one before it. */
export function neighbourOf(groups: SuggestionGroup[], id: string | null): string | null {
  const at = groups.findIndex((g) => g.id === id)
  return at < 0 ? null : (groups[at + 1] ?? groups[at - 1])?.id ?? null
}

/** What changes the groups: each run's suggestions and dismissals. */
export function suggestionSignature(runs: Pick<Run, 'id' | 'summary' | 'dismissed_suggestions'>[]): string {
  return JSON.stringify(runs.filter((r) => Array.isArray(r.summary?.findings) && r.summary.findings.length).map((r) => [r.id, r.dismissed_suggestions, r.summary?.findings]))
}
