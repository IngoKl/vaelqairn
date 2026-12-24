/** Which modules take a given parameter (from their ``Params`` JSON schema), for help texts that name them. */

interface ModuleLike { id: string; name: string; params_schema: { properties?: Record<string, unknown> } }

/** Names of the modules whose parameters include ``param`` (e.g. ``judge_target_id``), in the given order. */
export function modulesWithParam(modules: readonly ModuleLike[], param: string): string[] {
  return modules.filter((m) => param in (m.params_schema.properties ?? {})).map((m) => m.name)
}

/** "A, B and C" (an empty list gives ''). */
export function listInWords(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? ''
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

/**
 * The server's parameter validation message in plain words: "Invalid parameters: Attacker Target: Field
 * required" becomes "Attacker Target is required". Other messages pass through unchanged.
 */
export function readableParamError(message: string): string {
  if (!/^Invalid parameters:/i.test(message)) return message
  return message.replace(/^Invalid parameters:\s*/i, '').replace(/: Field required/g, ' is required')
}

/** What a project holds that can fill a module parameter: a planted canary or a knowledge entry. */
interface ProjectValue {
  kind: string
  /** Only for this target (empty: every target). */
  target_id?: string | null
}

/**
 * The values New Run puts into fields marked ``marker`` (``x-canaries``: the project's planted canaries,
 * ``x-knowledge``: its confirmed knowledge entries), per field: the items of the kinds the field names
 * that apply to ``targetId``, de-duplicated. Fields without the marker are left out.
 */
export function projectFills<T extends ProjectValue>(schema: { properties?: Record<string, unknown> }, marker: 'x-canaries' | 'x-knowledge', items: readonly T[], targetId: string, values: (item: T) => readonly string[]): Record<string, string[]> {
  const wanted: Record<string, string[]> = {}
  for (const [field, prop] of Object.entries(schema.properties ?? {})) {
    const kinds = (prop as Record<string, unknown> | null)?.[marker]
    if (!Array.isArray(kinds)) continue
    const fits = items.filter((i) => kinds.includes(i.kind) && (!i.target_id || i.target_id === targetId))
    wanted[field] = Array.from(new Set(fits.flatMap(values)))
  }
  return wanted
}
