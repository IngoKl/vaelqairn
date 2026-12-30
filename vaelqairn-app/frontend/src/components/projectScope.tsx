import { createContext, useContext, useEffect, useEffectEvent } from 'react'
import { Outlet, useLocation, useNavigate, useParams } from 'react-router'
import { ApiError } from '../api/client'
import { useProject, useProjects } from '../api/hooks'
import type { Project } from '../api/types'
import { forgetProject, lastProjectPath, readLastProject, rememberProject } from '../lib/lastProject'
import { projectPath, sectionPath, type ProjectSection } from '../lib/paths'
import { MissingItem } from './Layout'
import { Loading, useFeedback } from './ui'

const ProjectCtx = createContext<Project | null>(null)

/**
 * A project page asked for from a library page (Run, Chat with It) before any project existed: it
 * opens once the user has opened or created one, so the chosen target or prompt set is not lost.
 * Kept in memory only, and only for a while.
 */
let pendingOpen: { section: ProjectSection; search?: string; at: number } | null = null
const PENDING_FOR_MS = 15 * 60_000

/** The target of a pending Run or Chat with It, so the first project can start with it picked. */
export function pendingTargetId(): string | null {
  if (!pendingOpen || Date.now() - pendingOpen.at >= PENDING_FOR_MS) return null
  return new URLSearchParams(pendingOpen.search ?? '').get('target')
}

/** The workspace of one project: loads it, remembers it as the last-used one, and renders its pages. */
export function ProjectLayout() {
  const { projectId } = useParams()
  const { data: project, isLoading, error } = useProject(projectId)
  const missing = error instanceof ApiError && error.status === 404
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const loadedId = project?.id
  // Landed on the project itself (just created or opened): continue to the page asked for earlier.
  const continuePending = useEffectEvent((id: string) => {
    const pending = pendingOpen
    pendingOpen = null
    if (pending && Date.now() - pending.at < PENDING_FOR_MS && pathname.replace(/\/+$/, '') === projectPath(id)) {
      navigate(sectionPath(id, pending.section, pending.search), { replace: true })
    }
  })
  // Only when another project loads: later page changes inside it don't run this again.
  useEffect(() => {
    if (!loadedId) return
    rememberProject(loadedId)
    continuePending(loadedId)
  }, [loadedId])
  useEffect(() => {
    if (missing && projectId) forgetProject(projectId)
  }, [missing, projectId])
  if (isLoading) return <Loading />
  // A failed background refetch (e.g. the server restarting while runs are polled) keeps the loaded project.
  if (!project) return <MissingItem what="Project" error={error} backTo="/" backLabel="All Projects" />
  return (
    <ProjectCtx value={project}>
      {/* Keyed by project: switching projects starts every page (selection, report options) fresh. */}
      <Outlet key={project.id} />
    </ProjectCtx>
  )
}

/** The project of the page (inside ``/projects/:projectId``). */
export function useCurrentProject(): Project {
  const project = useContext(ProjectCtx)
  if (!project) throw new Error('useCurrentProject outside a project page')
  return project
}

/**
 * Opens a page of the last-used project from a library page (Run, Chat with It) and says which
 * project it is (runs and chats belong to it); an only project counts as last used. Without one it lands on the projects home and
 * keeps the request: the page opens in the first project the user opens or creates.
 */
export function useOpenInLastProject() {
  const navigate = useNavigate()
  const { toast } = useFeedback()
  const { data: projects } = useProjects()
  return (section: ProjectSection, search?: string) => {
    // With only one project there is nothing to choose.
    const only = projects?.length === 1 ? projects[0].id : null
    const last = readLastProject() ?? only
    if (!last) {
      pendingOpen = { section, search, at: Date.now() }
      toast('Open or create a project first: runs and chats belong to a project. Your selection opens there.', 'info')
    } else {
      const name = projects?.find((p) => p.id === last)?.name
      if (name) toast(`Opened in the project “${name}”`)
    }
    navigate(last ? sectionPath(last, section, search) : lastProjectPath(section, search))
  }
}
