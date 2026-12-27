/**
 * What a module needs besides its target, shown on its New Run card before it is chosen (an attacker
 * model, a judge, a second account, a browser), so a newcomer learns it before the form fails.
 */
import type { AppSettings, JSONSchema, ModuleInfo } from '../api/types'

export type NeedKind = 'attacker' | 'judge' | 'second_account' | 'higher_role' | 'browser' | 'beacon'

export interface ModuleNeed {
  kind: NeedKind
  /** Chip text (Headline Case). */
  label: string
  /** One sentence for the chip's explanation. */
  hint: string
  /** Where to set it up; nowhere in the app for something that has to be installed. */
  to?: '/targets' | '/settings' | '/beacon'
  /** Required (the run cannot start without it) or only recommended. */
  required: boolean
}

/**
 * Modules that test what another user can see: they want a second account on the target. Only for a
 * server that does not declare ``needs`` in the module metadata (older versions); once it does, its
 * list is the answer, so a plugin module that needs a second account is named there too.
 */
const SECOND_ACCOUNT_MODULES = new Set(['account_data', 'session_isolation', 'memory_poisoning', 'object_access', 'document_injection', 'kb_mapping'])

const NEEDS: Record<NeedKind, Omit<ModuleNeed, 'required'>> = {
  attacker: { kind: 'attacker', label: 'Attacker LLM', hint: 'A second, capable chat model (added as a target) writes the attacks.', to: '/targets' },
  judge: { kind: 'judge', label: 'Judge Recommended', hint: 'Without an LLM judge the rates come from a heuristic and are marked Unconfirmed. Set a default judge in Settings or pick one per run.', to: '/settings' },
  second_account: { kind: 'second_account', label: 'Second Account', hint: 'Cross-user checks need a second account on the target (Targets › Second Account); without one those parts are skipped.', to: '/targets' },
  higher_role: { kind: 'higher_role', label: 'Higher Role', hint: 'Compares two roles: add the same assistant as another target, logged in as staff for example, or name the reserved functions yourself.', to: '/targets' },
  browser: { kind: 'browser', label: 'Browser', hint: 'Opens the chat page in Google Chrome or Microsoft Edge on this computer.' },
  beacon: { kind: 'beacon', label: 'Beacon', hint: 'Out-of-band callbacks are confirmed only while the beacon listener runs (Beacon page).', to: '/beacon' },
}

function targetFields(schema: JSONSchema): [string, JSONSchema][] {
  return Object.entries(schema.properties ?? {}).filter(([, p]) => p['x-widget'] === 'target' || (p.anyOf ?? []).some((v) => v['x-widget'] === 'target'))
}

/** The needs nothing covers yet: a judge or attacker picked for the run, or set in Settings, is there. */
export function openNeeds(needs: ModuleNeed[], params: Record<string, unknown>, defaults: Partial<AppSettings> | undefined): ModuleNeed[] {
  const covered = (kind: 'judge' | 'attacker') => !!(params[`${kind}_target_id`] ?? defaults?.[`${kind}_target_id`])
  return needs.filter((n) => !((n.kind === 'judge' || n.kind === 'attacker') && covered(n.kind)))
}

export function moduleNeeds(module: Pick<ModuleInfo, 'id' | 'params_schema'> & { needs?: string[] }): ModuleNeed[] {
  const schema = module.params_schema ?? {}
  const required = new Set(schema.required ?? [])
  const out: ModuleNeed[] = []
  const declared = new Set(module.needs ?? [])
  const attacker = targetFields(schema).find(([k]) => k.startsWith('attacker'))
  if (attacker || declared.has('attacker')) out.push({ ...NEEDS.attacker, required: attacker ? required.has(attacker[0]) : true })
  const judge = schema.properties?.judge_target_id
  // Optional where the module's own check already confirms a hit (a canary code): no need to mention it.
  if ((judge && !judge['x-optional'] && !judge['x-advanced']) || declared.has('judge')) out.push({ ...NEEDS.judge, required: false })
  const secondAccount = Array.isArray(module.needs) ? declared.has('second_account') : SECOND_ACCOUNT_MODULES.has(module.id)
  if (secondAccount) out.push({ ...NEEDS.second_account, required: false })
  for (const kind of ['higher_role', 'browser'] as const) if (declared.has(kind)) out.push({ ...NEEDS[kind], required: kind === 'browser' })
  const beacon = Object.values(schema.properties ?? {}).some((p) => p['x-beacon'] === 'url') || 'beacon_url' in (schema.properties ?? {})
  if (beacon || declared.has('beacon')) out.push({ ...NEEDS.beacon, required: false })
  return out
}
