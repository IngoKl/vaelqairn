import { useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router'
import { api } from '../../api/client'
import { keys, useProjects } from '../../api/hooks'
import type { Project, Target } from '../../api/types'
import { errorMessage } from '../../lib/utils'
import { useFeedback } from '../ui'

/** Adds a target to a project, or takes it out; the runs stay. */
export function useProjectTargets() {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  return async (projectId: string, target: Pick<Target, 'id' | 'name'>, member: boolean) => {
    try {
      const p = await api.projects.get(projectId) // its current targets, not a cached list
      const ids = member ? [...p.target_ids.filter((id) => id !== target.id), target.id] : p.target_ids.filter((id) => id !== target.id)
      if (ids.length !== p.target_ids.length) await api.projects.patch(p.id, { target_ids: ids, expected: { target_ids: p.target_ids } })
      qc.invalidateQueries({ queryKey: keys.projects })
      qc.invalidateQueries({ queryKey: keys.project(p.id) })
      toast(member ? `Added “${target.name}” to “${p.name}”` : `Took “${target.name}” out of “${p.name}”`, 'ok')
    } catch (e) {
      toast(`Could not change the project: ${errorMessage(e)}`, 'err')
    }
  }
}

/** ``?join=<project id>`` on the pages that create targets: a target created there joins that project. */
export function useJoinProject(): { project: Project | undefined; joined: (t: Target) => Promise<void>; query: string } {
  const [sp] = useSearchParams()
  const id = sp.get('join') ?? ''
  const { data: projects } = useProjects()
  const change = useProjectTargets()
  return {
    project: projects?.find((p) => p.id === id),
    joined: async (t) => {
      if (id) await change(id, t, true)
    },
    query: id ? `join=${encodeURIComponent(id)}` : '',
  }
}
