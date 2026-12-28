/**
 * URLs of the project workspace. Everything (runs, chat, findings, reports) lives inside a project;
 * targets, prompt sets, Beacon and Settings stay app-wide. Pure helpers, so every link agrees.
 */

/** Pages inside a project (the overview is the project's own URL). */
export type ProjectSection = 'new-run' | 'autopilot' | 'runs' | 'chat' | 'compare' | 'findings' | 'knowledge' | 'notes' | 'report'

/** The pages of a project in sidebar order, with their labels: the sidebar and the search palette both list these. */
export const PROJECT_PAGES: readonly { sub: ProjectSection | ''; label: string }[] = [
  { sub: '', label: 'Overview' },
  { sub: 'new-run', label: 'New Run' },
  { sub: 'autopilot', label: 'Autopilot' },
  { sub: 'runs', label: 'Runs' },
  { sub: 'chat', label: 'Chat' },
  { sub: 'compare', label: 'Compare' },
  { sub: 'findings', label: 'Findings' },
  { sub: 'knowledge', label: 'Knowledge' },
  { sub: 'notes', label: 'Notes' },
  { sub: 'report', label: 'Report' },
]

const PROJECT_SECTIONS: readonly ProjectSection[] = PROJECT_PAGES.flatMap((p) => (p.sub ? [p.sub] : []))

interface RunRef { id: string; module: string; project_id: string | null }

/** ``/projects/<id>`` or a page in it (``sub`` may carry a query: ``"new-run?module=batch"``). */
export function projectPath(projectId: string, sub?: string): string {
  const base = `/projects/${encodeURIComponent(projectId)}`
  const rest = (sub ?? '').replace(/^\/+/, '')
  return rest ? `${base}/${rest}` : base
}

/** A ``?query`` (with its ``?``), or '' for none. */
export function normalizeSearch(search: string | null | undefined): string {
  const s = (search ?? '').replace(/^\?+/, '')
  return s ? `?${s}` : ''
}

/**
 * Every run, chat and finding belongs to a project (the server places them, General by default);
 * an item without one (never sent by the server) links to the projects home instead of a dead URL.
 */
const NO_PROJECT = '/'

/** The run's detail page (also for chat sessions: results table, annotations, details). */
export function runDetailPath(run: Pick<RunRef, 'id' | 'project_id'>, search?: string): string {
  return run.project_id ? projectPath(run.project_id, `runs/${encodeURIComponent(run.id)}`) + normalizeSearch(search) : NO_PROJECT
}

/** The chat view of a chat session. */
export function chatPath(run: Pick<RunRef, 'id' | 'project_id'>): string {
  return run.project_id ? projectPath(run.project_id, `chat/${encodeURIComponent(run.id)}`) : NO_PROJECT
}

/** Where a run opens: chat sessions in the chat view, other runs on their detail page. */
export function runPath(run: RunRef, search?: string): string {
  return run.module === 'chat' ? chatPath(run) : runDetailPath(run, search)
}

/** A target's page: how it works, what it allows, where it is used. */
export function targetPath(targetId: string): string {
  return `/targets/${encodeURIComponent(targetId)}`
}

/** A target's editor. */
export function targetEditPath(targetId: string): string {
  return `${targetPath(targetId)}/edit`
}

/** Creating a target: the choice of how to start, or (``from``) the import or the kind to set up. ``query``: more
 *  parameters, e.g. the project it joins. */
export function newTargetPath(from = '', query = ''): string {
  return `/targets/new${normalizeSearch([from && `from=${encodeURIComponent(from)}`, query].filter(Boolean).join('&'))}`
}

/** A prompt set's editor (a benchmark set redirects to ``benchmarkPath``). */
export function promptSetPath(setId: string): string {
  return `/prompt-sets/${encodeURIComponent(setId)}`
}

/** A benchmark set's editor. */
export function benchmarkPath(setId: string): string {
  return `/benchmarks/${encodeURIComponent(setId)}`
}

/** An Autopilot session's dashboard. */
export function autopilotPath(session: { id: string; project_id: string }): string {
  return projectPath(session.project_id, `autopilot/${encodeURIComponent(session.id)}`)
}

/** A finding, opened in its project's Findings page. */
export function findingPath(finding: { id: string; project_id: string | null }): string {
  const query = `?id=${encodeURIComponent(finding.id)}`
  return finding.project_id ? projectPath(finding.project_id, `findings${query}`) : NO_PROJECT
}

/** A note, opened in its project's Notes page. */
export function notePath(note: { id: string; project_id: string }): string {
  return projectPath(note.project_id, `notes?id=${encodeURIComponent(note.id)}`)
}

/** A result, opened in its run's Results tab. */
export function resultPath(run: Pick<RunRef, 'id' | 'project_id'>, resultId: number | string): string {
  return runDetailPath(run, `tab=results&result=${encodeURIComponent(String(resultId))}`)
}

/** The project id and page of a URL inside a project (``null`` outside projects). */
export function parseProjectPath(pathname: string): { projectId: string; section: ProjectSection | null; rest: string } | null {
  const m = /^\/projects\/([^/?#]+)(?:\/([^/?#]+))?(\/[^?#]*)?/.exec(pathname)
  if (!m) return null
  const section = (PROJECT_SECTIONS as readonly string[]).includes(m[2] ?? '') ? (m[2] as ProjectSection) : null
  let projectId = m[1]
  try {
    projectId = decodeURIComponent(projectId)
  } catch {
    // A malformed escape ("/projects/%"): no project has that id, so the page says "not found"
    // instead of the whole shell failing on the URIError.
  }
  return { projectId, section, rest: m[3] ?? '' }
}

/** Switching projects keeps the page (Runs stays Runs) but not the item (a run belongs to one project). */
export function switchProjectPath(pathname: string, projectId: string): string {
  const current = parseProjectPath(pathname)
  return projectPath(projectId, current?.section ?? undefined)
}

/** A page of a project with its query: ``sectionPath('p1', 'new-run', 'target=t1')``. */
export function sectionPath(projectId: string, section: ProjectSection, search?: string | null): string {
  return projectPath(projectId, section) + normalizeSearch(search)
}

