/** What New Run sends, and what Edit & Re-Run starts from. */
import type { JSONSchema, Run, RunCreate, RunOptions } from '../api/types'
import { withRateOverride } from './rateUnits'

/**
 * The module parameters Edit & Re-Run starts from: what the run asked for, not what its launch adapted
 * to the target (``params.requested`` keeps the values it changed, e.g. a scope it skipped). Re-Run
 * does the same, so a part that could not be tested then is tried again. Parameters the project's
 * knowledge filled (``param:<name>``) are left out, to be filled again.
 */
export function prefillParams(run: Pick<Run, 'params'>): Record<string, unknown> {
  const filled = run.params?.knowledge ?? {}
  return Object.fromEntries(Object.entries({ ...(run.params?.module ?? {}), ...(run.params?.requested ?? {}) }).filter(([k]) => !(`param:${k}` in filled)))
}

/** The original run's typed variables for Edit & Re-Run: those its knowledge filled are left to be filled again. */
export function prefillVariables(params: Run['params']): Record<string, string[]> {
  const filled = params.knowledge ?? {}
  return Object.fromEntries(Object.entries(params.variables ?? {}).filter(([k]) => !(k in filled)))
}

/**
 * ``params`` without the names the module's schema no longer has (a launch refuses those), and which
 * were left out. A schema that takes extra names keeps everything.
 */
export function knownParams(params: Record<string, unknown>, schema: JSONSchema): { params: Record<string, unknown>; dropped: string[] } {
  const properties = schema.properties ?? {}
  if (schema.additionalProperties) return { params, dropped: [] }
  const dropped = Object.keys(params).filter((k) => !Object.hasOwn(properties, k))
  return { params: Object.fromEntries(Object.entries(params).filter(([k]) => !dropped.includes(k))), dropped }
}

/** The values typed for the prompt set's variables: one per line, variables without a value left out. */
export function typedVariables(varText: Record<string, string>): Record<string, string[]> {
  return Object.fromEntries(
    Object.entries(varText)
      .map(([k, t]): [string, string[]] => [
        k,
        t
          .split(/\r?\n/)
          .map((x) => x.trim())
          .filter(Boolean),
      ])
      .filter(([, v]) => v.length > 0),
  )
}

/**
 * ``params`` with what the project holds for each field (``wanted``) in place of what it put there before
 * (``before``), e.g. for another target; typed values stay. ``added`` is the ``before`` of the next call.
 */
export function refillParams(params: Record<string, unknown>, before: Record<string, string[]>, wanted: Record<string, string[]>): { params: Record<string, unknown>; added: Record<string, string[]> } {
  const next = { ...params }
  const added: Record<string, string[]> = {}
  // Also the fields nothing is wanted for any more: the known bypasses of a target name none for one without.
  for (const field of new Set([...Object.keys(before), ...Object.keys(wanted)])) {
    const typed = (Array.isArray(next[field]) ? (next[field] as string[]) : []).filter((v) => !before[field]?.includes(v))
    added[field] = (wanted[field] ?? []).filter((v) => !typed.includes(v))
    next[field] = [...typed, ...added[field]]
  }
  return { params: next, added }
}

/**
 * ``params`` as they are sent: a field that holds just what the project's knowledge put into it
 * (``fromKnowledge``) stays out. The launch then fills it by the same rule and records the entries it
 * used, which it can't do for values it is given.
 */
export function sentParams(params: Record<string, unknown>, fromKnowledge: Record<string, string[]>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(params).filter(([k, v]) => !fromKnowledge[k]?.length || JSON.stringify(v) !== JSON.stringify(fromKnowledge[k])))
}

/** What the form holds for a run. */
export interface RunForm {
  module: string
  targetId: string
  surfaceId: string | null
  setId: string | null
  varText: Record<string, string>
  params: Record<string, unknown>
  /** What the project's knowledge put into which parameters. */
  fromKnowledge: Record<string, string[]>
  options: RunOptions
  name: string
  tags: string[]
  notes: string
  projectId: string
}

/** The request of a run, for its estimate and its launch. The server refuses a field it doesn't know. */
export function runBody(form: RunForm): RunCreate {
  return {
    module: form.module,
    target_id: form.targetId,
    surface_id: form.surfaceId,
    prompt_set_id: form.setId,
    variables: typedVariables(form.varText),
    params: sentParams(form.params, form.fromKnowledge),
    options: withRateOverride(form.options),
    name: form.name,
    tags: form.tags,
    notes: form.notes,
    project_id: form.projectId,
  }
}

/**
 * What the estimate of a run depends on: everything that is sent except its labels (name, tags and
 * notes), so typing a name neither asks for a new estimate nor holds back Launch Run meanwhile.
 */
export function estimateKey(body: RunCreate): string {
  return JSON.stringify({ ...body, name: '', tags: [], notes: '' })
}
