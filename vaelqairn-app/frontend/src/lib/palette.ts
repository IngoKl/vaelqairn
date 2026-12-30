/** The "Go To" part of the search palette: pages and projects matching what was typed. Pure. */
import { PROJECT_PAGES, projectPath } from './paths'

export interface PaletteItem {
  key: string
  /** ``page``, ``project`` or a search hit kind (``run``, ``result``, ``finding``, ``note``). */
  group: string
  title: string
  context?: string
  snippet?: string
  to: string
}

interface ProjectRef { id: string; name: string; last_activity_at?: string | null; updated_at: string }

const APP_PAGES: [string, string][] = [
  ['/', 'All Projects'],
  ['/targets', 'Targets'],
  ['/helper-models', 'Helper Models'],
  ['/prompt-sets', 'Prompt Sets'],
  ['/benchmarks', 'Benchmarks'],
  ['/beacon', 'Beacon'],
  ['/settings', 'Settings'],
]

/** Every word of ``query`` starts a word of ``text`` ("new r" finds "New Run", "set" finds "Prompt Sets"). */
export function wordsMatch(text: string, query: string): boolean {
  const words = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((q) => words.some((w) => w.startsWith(q)))
}

/**
 * Pages (the project's first) and, while typing, other projects by name (at most 5). With nothing
 * typed: every page, no projects.
 */
export function paletteItems(query: string, project: ProjectRef | null, projects: ProjectRef[]): PaletteItem[] {
  const q = query.trim()
  const pages: PaletteItem[] = [
    ...(project ? PROJECT_PAGES.map(({ sub, label: title }) => ({ key: `page:${sub || 'overview'}`, group: 'page', title, context: project.name, to: projectPath(project.id, sub || undefined) })) : []),
    ...APP_PAGES.map(([to, title]) => ({ key: `page:${to}`, group: 'page', title, to })),
  ]
  if (!q) return pages
  const others = projects
    .filter((p) => p.id !== project?.id && p.name.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (b.last_activity_at ?? b.updated_at).localeCompare(a.last_activity_at ?? a.updated_at))
    .slice(0, 5)
    .map((p) => ({ key: `project:${p.id}`, group: 'project', title: p.name, context: 'Project', to: projectPath(p.id) }))
  return [...pages.filter((p) => wordsMatch(p.title, q)), ...others]
}
