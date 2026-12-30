import type { Run } from '../api/types'

/** What a run used that is gone, so Edit & Re-Run asks for another: its target (or helper model) and its prompt set. */
export function missingFromRun(run: Pick<Run, 'target_id' | 'prompt_set_id'>, targets: { id: string }[], sets: { id: string }[]): { missingSet: boolean; missingTarget: boolean } {
  return {
    missingSet: !!run.prompt_set_id && !sets.some((s) => s.id === run.prompt_set_id),
    missingTarget: !run.target_id || !targets.some((t) => t.id === run.target_id),
  }
}
