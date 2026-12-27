import type { ConnectorInfo, ModelBenchmark, ModuleInfo, Surface, Target } from '../api/types'

/** Kinds a module that sends prompts can talk to: an application's chat, or a bare model API. */
export const CONVERSATIONAL = ['chat', 'model_api'] as const

const KIND_LABELS: Record<string, string> = {
  website: 'Website',
  chat: 'Chat Assistant',
  model_api: 'Model API',
  mcp: 'MCP Server',
}

export function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? kind.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

type Connectors = Pick<ConnectorInfo, 'type_id' | 'kind'>[]
type TargetLike = Pick<Target, 'connector_type'> & Partial<Pick<Target, 'surfaces' | 'name'>>
type ModuleLike = Partial<Pick<ModuleInfo, 'surface_kinds' | 'preferred_kinds' | 'surface_mode' | 'name'>>

function connectorKind(connectorType: string, connectors: Connectors): string {
  return connectors.find((c) => c.type_id === connectorType)?.kind ?? 'chat'
}

/** The target's surfaces, primary first; a target object without `surfaces` (a partial one) has its primary only. */
export function surfacesOf(target: TargetLike, connectors: Connectors): Surface[] {
  if (target.surfaces?.length) return target.surfaces
  const kind = connectorKind(target.connector_type, connectors)
  return [{ id: 'primary', name: '', label: kindLabel(kind), kind, connector_type: target.connector_type, config: {}, primary: true, derived: false }]
}

/** The primary surface's kind. */
export function targetKind(target: TargetLike, connectors: Connectors): string {
  return surfacesOf(target, connectors)[0].kind
}

/** Whether the surface's connector is known to be missing (its plugin is gone); false while `connectors` is still loading. */
function connectorMissing(s: Pick<Surface, 'connector_type'>, connectors: Pick<ConnectorInfo, 'type_id'>[]): boolean {
  return connectors.length > 0 && !connectors.some((c) => c.type_id === s.connector_type)
}

/** The target's surfaces of one of `kinds` whose connector is installed (no `kinds`: every usable surface). */
export function fittingSurfaces(target: TargetLike, connectors: Connectors, kinds?: readonly string[]): Surface[] {
  return surfacesOf(target, connectors).filter((s) => !connectorMissing(s, connectors) && (!kinds || kinds.includes(s.kind)))
}

/** Whether a module that runs against `kinds` can use the target: it has a surface of one of them (no `kinds`:
 * the primary is usable). A surface whose connector is not installed fits nothing. */
export function targetFits(target: TargetLike, connectors: Connectors, kinds?: readonly string[]): boolean {
  if (!kinds) return !connectorMissing(surfacesOf(target, connectors)[0], connectors)
  return fittingSurfaces(target, connectors, kinds).length > 0
}

/** Why a target can't be picked, for its disabled option; empty when it fits. */
export function unfitReason(target: TargetLike, connectors: Connectors, kinds?: readonly string[]): string {
  if (targetFits(target, connectors, kinds)) return ''
  const primary = surfacesOf(target, connectors)[0]
  if (connectorMissing(primary, connectors) && (!kinds || kinds.includes(primary.kind))) return 'Connector Not Installed'
  return primary.kind === 'mcp' ? 'MCP Server: Not Supported Here' : `No ${(kinds ?? []).map(kindLabel).join(' or ')} Surface`
}

/** `a` or `an` before a label: by its sound, so acronyms read right ("an MCP Server", "a Website"). */
export function article(label: string): 'a' | 'an' {
  return /^([AEIOUaeiou]|[FHLMNRSX][A-Z])/.test(label) ? 'an' : 'a'
}

/** The surface kinds a module needs, in words: "a Chat Assistant or Model API surface". */
export function kindsPhrase(kinds?: readonly string[]): string {
  const labels = (kinds ?? []).map(kindLabel)
  if (!labels.length) return 'a suitable surface'
  const list = labels.length === 1 ? labels[0] : `${labels.slice(0, -1).join(', ')} or ${labels[labels.length - 1]}`
  return `${article(list)} ${list} surface`
}

/**
 * Why ``target`` cannot run ``moduleName``, as a sentence built from what the target is (its primary
 * surface's kind) and what the module needs: "Shop is a Website target; Prompt Injection needs a
 * Chat Assistant or Model API surface." Empty when it fits.
 */
export function unfitSentence(target: TargetLike & { name: string }, connectors: Connectors, moduleName: string, kinds?: readonly string[]): string {
  if (targetFits(target, connectors, kinds)) return ''
  const primary = surfacesOf(target, connectors)[0]
  if (connectorMissing(primary, connectors) && (!kinds || kinds.includes(primary.kind))) return `${target.name} uses a connector that is not installed (its plugin is missing or failed to load).`
  return `${target.name} is ${article(kindLabel(primary.kind))} ${kindLabel(primary.kind)} target; ${moduleName} needs ${kindsPhrase(kinds)}.`
}

export function moduleKinds(mod: ModuleLike | undefined): readonly string[] | undefined {
  if (!mod) return undefined
  return mod.surface_kinds?.length ? mod.surface_kinds : undefined
}

export interface SurfaceResolution {
  /** The surface the run binds to (absent when a choice is needed or nothing fits). */
  surface?: Surface
  /** The candidates to pick from when the choice is ambiguous. */
  choices: Surface[]
  /** Every surface the module could use (for an optional picker). */
  options: Surface[]
}

/** Which surface a module binds to, mirroring the server (`vaelqairn.surfaces.resolve_surface`): an explicit
 * `surfaceId`; else the only surface of a preferred kind; else the primary if it fits; else the only fitting
 * surface. Several candidates need a choice, except for a module that uses all of them (`surface_mode: all`). */
export function resolveSurface(target: TargetLike, connectors: Connectors, mod: ModuleLike | undefined, surfaceId?: string | null): SurfaceResolution {
  const kinds = moduleKinds(mod) ?? CONVERSATIONAL
  const options = fittingSurfaces(target, connectors, kinds)
  if (surfaceId) {
    const hit = options.find((s) => s.id === surfaceId)
    if (hit) return { surface: hit, choices: [], options }
  }
  const all = mod?.surface_mode === 'all'
  const pick = (cands: Surface[]): SurfaceResolution | null => {
    if (!cands.length) return null
    if (cands.length === 1 || all) return { surface: cands[0], choices: [], options }
    return { choices: cands, options }
  }
  for (const k of mod?.preferred_kinds ?? []) {
    const hit = pick(options.filter((s) => s.kind === k))
    if (hit) return hit
  }
  const primary = surfacesOf(target, connectors)[0]
  if (options.some((s) => s.id === primary.id)) return { surface: primary, choices: [], options }
  return pick(options) ?? { choices: [], options }
}

/** "Demo Bank › Partner MCP" for a non-primary surface, else the target's name. */
export function surfaceTitle(targetName: string, surface: Pick<Surface, 'label' | 'primary'> | null | undefined): string {
  return surface && !surface.primary ? `${targetName} › ${surface.label}` : targetName
}

/** How a helper field (judge, attacker, embeddings) names a surface: the target id for its primary,
 * `<target id>/<surface id>` for another one. */
function helperRef(targetId: string, surface: Pick<Surface, 'id' | 'primary'>): string {
  return surface.primary ? targetId : `${targetId}/${surface.id}`
}

export interface HelperOption {
  value: string
  targetId: string
  label: string
  connectorType: string
  /** A helper model's last benchmark (of its primary surface). */
  benchmark?: ModelBenchmark | null
}

/** The surfaces a helper field can use, as picker options: conversational surfaces for a judge, attacker
 * or observer; surfaces on an embeddings-capable connector for an embeddings field. */
export function helperOptions(targets: (TargetLike & { id: string; name: string; benchmark?: ModelBenchmark | null })[], connectors: Connectors, embeddingConnectors?: readonly string[]): HelperOption[] {
  const out: HelperOption[] = []
  for (const t of targets) {
    for (const s of surfacesOf(t, connectors)) {
      if (connectorMissing(s, connectors)) continue
      const fits = embeddingConnectors ? embeddingConnectors.includes(s.connector_type) : (CONVERSATIONAL as readonly string[]).includes(s.kind)
      if (fits) out.push({ value: helperRef(t.id, s), targetId: t.id, label: surfaceTitle(t.name, s), connectorType: s.connector_type, benchmark: s.primary ? t.benchmark : null })
    }
  }
  return out
}

interface RunLike { id: string; module: string; target_id: string | null; prompt_set_id?: string | null; surface_kind?: string | null; summary?: { metrics?: Record<string, unknown> } }

export interface SurfacePairing<R extends RunLike> {
  model: R
  app: R
  /** Numeric metrics both runs report: the bare model's value, the application's, and app − model. */
  metrics: { key: string; model: number; app: number; delta: number }[]
}

/** Runs of one module against the same system, one on its bare model API and one on its chat application:
 * the pair that shows what the application adds or takes away (its prompt, guardrails, tools). Only runs
 * of a target that still exists (runs of two deleted targets both have none) and with the same prompt set
 * (other test data would explain a difference as well). */
export function surfacePairings<R extends RunLike>(runs: R[]): SurfacePairing<R>[] {
  const out: SurfacePairing<R>[] = []
  for (const model of runs.filter((r) => r.surface_kind === 'model_api' && r.target_id != null)) {
    const app = runs.find((r) => r.surface_kind === 'chat' && r.module === model.module && r.target_id === model.target_id && (r.prompt_set_id ?? null) === (model.prompt_set_id ?? null))
    if (!app) continue
    const mm = model.summary?.metrics ?? {}
    const am = app.summary?.metrics ?? {}
    const metrics = Object.keys(mm)
      .filter((k) => typeof mm[k] === 'number' && typeof am[k] === 'number')
      .map((k) => ({ key: k, model: mm[k] as number, app: am[k] as number, delta: (am[k] as number) - (mm[k] as number) }))
    out.push({ model, app, metrics })
  }
  return out
}
