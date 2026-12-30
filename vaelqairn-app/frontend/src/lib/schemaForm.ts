/**
 * Reading Pydantic JSON schemas for the generated forms (pure, so it can be tested): unwrapping
 * optional and ``$ref`` fields, defaults, labels, visibility rules and list text.
 */
import type { AppSettings, BeaconStatus, JSONSchema } from '../api/types'
import { humanize } from './utils'

type Obj = Record<string, unknown>

/** A ``$ref`` (or a single ``allOf``) replaced by the definition it points to. */
export function resolve(schema: JSONSchema, root: JSONSchema): JSONSchema {
  if (schema.$ref) {
    const name = schema.$ref.split('/').pop() ?? ''
    const target = root.$defs?.[name] ?? {}
    return { ...target, ...Object.fromEntries(Object.entries(schema).filter(([k]) => k !== '$ref')) }
  }
  if (schema.allOf?.length === 1) return { ...resolve(schema.allOf[0], root), ...schema, allOf: undefined }
  return schema
}

/** The form hints (``x-*`` keys) of a schema. */
function hintsOf(s: JSONSchema): JSONSchema {
  return Object.fromEntries(Object.entries(s).filter(([k, v]) => k.startsWith('x-') && v !== undefined))
}

/** Unwrap Optional[X] (anyOf [X, null]) → [X, nullable]. */
export function unwrap(schema: JSONSchema, root: JSONSchema): [JSONSchema, boolean] {
  const s = resolve(schema, root)
  const variants = s.anyOf ?? s.oneOf
  if (variants) {
    const nonNull = variants.filter((v) => v.type !== 'null').map((v) => resolve(v, root))
    const nullable = nonNull.length < variants.length
    if (nonNull.length === 1) {
      const inner = nonNull[0]
      // Hints (``x-*``) sit next to ``anyOf`` on the property, not on the variant: keep them.
      return [{ ...inner, ...hintsOf(s), title: s.title ?? inner.title, description: s.description ?? inner.description, default: s.default ?? inner.default }, nullable]
    }
    // A choice of constants, each with its own title (``oneOf: [{const, title}, …]``): an enum with labels.
    if (nonNull.length > 1 && nonNull.every((v) => 'const' in v)) {
      return [{ ...s, anyOf: undefined, oneOf: undefined, type: undefined, enum: nonNull.map((v) => v.const), 'x-enum-labels': nonNull.map((v) => v.title ?? null) }, nullable]
    }
    return [{ ...s, type: undefined }, nullable]
  }
  return [s, false]
}

/**
 * Display label of an enum option: the schema's own label when it has one (``x-enum-labels`` as a
 * list or a value → label map, or ``x-enumNames``), else the value in Headline Case ("server_id" →
 * "Server ID").
 */
export function enumLabel(s: JSONSchema, value: unknown, index: number): string {
  const labels = s['x-enum-labels'] ?? s['x-enumNames']
  const own: unknown = Array.isArray(labels) ? labels[index] : labels && typeof labels === 'object' ? (labels as Record<string, unknown>)[String(value)] : undefined
  if (typeof own === 'string' && own) return own
  return typeof value === 'string' ? humanize(value) : String(value)
}

/**
 * The item schema of a list of choices (``list[Literal[...]]``) with the option labels to show. The
 * labels sit on the items, or on the list property itself, next to ``items``: that is where
 * ``Field(json_schema_extra=form_hints(enum_labels=…))`` on the list field puts them.
 */
export function listItemSchema(list: JSONSchema, item: JSONSchema): JSONSchema {
  const labels = item['x-enum-labels'] ?? item['x-enumNames'] ?? list['x-enum-labels'] ?? list['x-enumNames']
  return labels === undefined ? item : { ...item, 'x-enum-labels': labels }
}

/** The widget a (unwrapped) property gets. */
export function kindOf(s: JSONSchema): string {
  if (s['x-channels']) return 'channels'
  if (s['x-kit']) return 'kit'
  if (s['x-widget']) return s['x-widget']
  if (s.enum) return 'enum'
  const t = Array.isArray(s.type) ? s.type.find((x) => x !== 'null') : s.type
  if (t === 'string') return 'string'
  if (t === 'integer' || t === 'number') return 'number'
  if (t === 'boolean') return 'boolean'
  if (t === 'array') return 'array'
  if (t === 'object') {
    if (s.properties) return 'object'
    if (s.additionalProperties && typeof s.additionalProperties === 'object' && s.additionalProperties.type === 'string') return 'keyvalue'
    return 'json'
  }
  if (s.properties) return 'object'
  return 'json'
}

export function defaultsFor(schema: JSONSchema): Obj {
  const out: Obj = {}
  for (const [k, p] of Object.entries(schema.properties ?? {})) {
    if (p.default !== undefined) out[k] = structuredClone(p.default)
  }
  return out
}

/** Top-level property names rendered with the model picker. */
export function modelFields(schema: JSONSchema): string[] {
  return Object.entries(schema.properties ?? {})
    .filter(([, p]) => kindOf(unwrap(p, schema)[0]) === 'model')
    .map(([k]) => k)
}

/** A ``x-show-if`` condition per controlling field: the values it must have, or ``{not: [...]}`` the values it must not have. */
export type ShowIfRule = Record<string, unknown[] | { not: unknown[] }>

/**
 * Fields that only matter for some value of a sibling field: ``x-show-if: {field: [values]}`` on the
 * property (module params declare it), or these known connector settings (e.g. the auth header name
 * only with header auth).
 */
const SHOW_IF: Record<string, ShowIfRule> = {
  auth_header_name: { auth_type: ['header'] },
  auth_token: { auth_type: ['bearer', 'header'] },
  auth_username: { auth_type: ['basic'] },
  auth_password: { auth_type: ['basic'] },
  client_id_format: { conversation_mode: ['client_id'] },
}

export function fieldVisible(key: string, prop: JSONSchema, props: Record<string, JSONSchema>, value: Obj): boolean {
  const rule = (prop['x-show-if'] as ShowIfRule | undefined) ?? SHOW_IF[key]
  if (!rule) return true
  return Object.entries(rule).every(([other, allowed]) => {
    if (!(other in props)) return true // the controlling field isn't part of this form
    const current = value[other] === undefined ? props[other].default : value[other]
    if (Array.isArray(allowed)) return allowed.includes(current)
    // ``{not: [null, ""]}``: shown once the controlling field has any value.
    return !allowed.not.includes(current ?? null)
  })
}

/**
 * Where a field goes in the form: ``main``, the collapsed ``advanced`` section (``x-advanced``), or
 * ``danger`` (``x-danger``: switches that make a module send side-effecting requests), shown last
 * with warning styling.
 */
export function fieldSection(prop: JSONSchema, inner: JSONSchema): 'main' | 'advanced' | 'danger' {
  if (prop['x-danger'] || inner['x-danger']) return 'danger'
  if (prop['x-advanced'] || inner['x-advanced']) return 'advanced'
  return 'main'
}

export interface FormGroup {
  id: string
  title: string
  help: string
  /** Open from the start. */
  open?: boolean
  fields: [string, JSONSchema][]
}

/** A long form's groups (``x-groups`` of its schema) with the ``fields`` that are shown, in the schema's order; a field
 *  no group names comes last, under More. Without groups: none. */
export function fieldGroups(schema: JSONSchema, fields: [string, JSONSchema][]): FormGroup[] {
  const declared = schema['x-groups'] as { id: string; title: string; help: string; open?: boolean; fields: string[] }[] | undefined
  if (!declared?.length) return []
  const named = new Set(declared.flatMap((g) => g.fields))
  const rest = fields.filter(([k]) => !named.has(k))
  return [
    ...declared.map((g) => ({ ...g, fields: fields.filter(([k]) => g.fields.includes(k)) })),
    { id: 'rest', title: 'More', help: 'Other settings.', fields: rest },
  ].filter((g) => g.fields.length > 0)
}

/** The labels of the fields whose value is not their default. */
export function changedFields(fields: [string, JSONSchema][], value: Obj, root: JSONSchema): string[] {
  const empty = (v: unknown) => v === undefined || v === null || v === '' || (typeof v === 'object' && Object.keys(v).length === 0)
  return fields
    .filter(([k, p]) => {
      const fallback = p.default ?? unwrap(p, root)[0].default
      const now = value[k]
      return now !== undefined && !(empty(now) && empty(fallback)) && JSON.stringify(now) !== JSON.stringify(fallback)
    })
    .map(([k, p]) => p.title ?? humanize(k))
}

/**
 * Labels of the side-effect (``danger``) switches that are on in ``value``, so a launch summary can
 * ask before such a run starts.
 */
export function activeDangerFields(schema: JSONSchema, value: Obj): string[] {
  return Object.entries(schema.properties ?? {})
    .filter(([, p]) => fieldSection(p, unwrap(p, schema)[0]) === 'danger' && kindOf(unwrap(p, schema)[0]) === 'boolean')
    .filter(([k, p]) => (value[k] === undefined ? p.default : value[k]) === true)
    .map(([k, p]) => p.title ?? humanize(k))
}

export type BeaconField = 'url' | 'domain'

/**
 * What an empty ``x-beacon`` field becomes at launch: the Beacon page's URL (``url``) or its
 * host:port (``domain``) while the listener runs; else no tracking URL and the placeholder domain.
 */
export function beaconFallback(kind: BeaconField, status: Pick<BeaconStatus, 'running' | 'effective_base_url'> | undefined): string | null {
  const url = status?.running ? status.effective_base_url : ''
  if (kind === 'url') return url || null
  if (!url) return 'attacker.example'
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

/** The allowed range of a number field: "1–10", "at least 1", "at most 5" ('' without bounds). */
export function rangeText(min: number | undefined, max: number | undefined): string {
  if (min !== undefined && max !== undefined) return `${min}–${max}`
  if (min !== undefined) return `at least ${min}`
  if (max !== undefined) return `at most ${max}`
  return ''
}

/** The help of a list field, saying how to separate its items (unless it already does). */
export function listHelp(help: string | undefined, numeric: boolean): string {
  const how = numeric ? 'Separate values with commas.' : 'One per line.'
  if (!help) return how
  if (numeric ? /comma/i.test(help) : /one per line|per line/i.test(help)) return help
  return `${help.trim().replace(/\.?$/, '.')} ${how}`
}

/**
 * The items of a list field's text: text items one per line (a fragment such as "You are Ava, the
 * bank's assistant" keeps its comma), numbers separated by commas (or lines).
 */
export function parseListText(text: string, numeric: false): string[]
export function parseListText(text: string, numeric: true, integer?: boolean): number[]
export function parseListText(text: string, numeric: boolean, integer = false): (string | number)[] {
  if (!numeric) return text.split(/\r?\n/).map((x) => x.trim()).filter(Boolean)
  return text
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean)
    .map((p) => (integer ? parseInt(p, 10) : parseFloat(p)))
    .filter((n) => !Number.isNaN(n))
}

/** The text a list field shows for its items (the inverse of ``parseListText``). */
export function formatListText(items: unknown[], numeric: boolean): string {
  return items.map(String).join(numeric ? ', ' : '\n')
}

/** The items of a comma-separated text ("a, b,"): trimmed, empty ones dropped. */
export function parseCommaList(text: string): string[] {
  return text.split(',').map((x) => x.trim()).filter(Boolean)
}

/**
 * The text a comma-separated list input shows for ``items``: what was typed while it still means those
 * items, else the items joined again (the list changed from outside). Rebuilding the text from the list
 * on every key press would swallow a trailing comma or space, so a second item could never be typed.
 */
export function commaListText(typed: string, items: readonly string[]): string {
  const now = parseCommaList(typed)
  return now.length === items.length && now.every((x, i) => x === items[i]) ? typed : items.join(', ')
}

/** Fields an empty value fills from the app-wide default (Settings) when the run starts. */
export const APP_DEFAULT_FIELDS = ['judge_target_id', 'embedding_target_id', 'attacker_target_id'] as const

/** ``value`` with the form's empty app-default fields filled from Settings, as the launch fills them. */
export function withAppDefaults(value: Obj, props: Record<string, JSONSchema>, settings: Partial<AppSettings> | undefined): Obj {
  const out = { ...value }
  for (const k of APP_DEFAULT_FIELDS) {
    if (k in props && !out[k] && settings?.[k]) out[k] = settings[k]
  }
  return out
}

/** Connectors that can serve an OpenAI-compatible ``/embeddings`` endpoint. */
export const EMBEDDING_CONNECTORS = ['openai_chat']

/** What a number field's text means, ``NaN`` when nothing. A comma is a decimal comma ("0,7" on a German keyboard),
 * but in a whole number one before every three digits groups them ("10,000"). */
export function parseNumber(text: string, integer = false): number {
  const grouped = integer && /^[+-]?[1-9]\d{0,2}(,\d{3})+$/.test(text.trim())
  const t = grouped ? text.trim().replaceAll(',', '') : text.trim().replace(/^([+-]?\d*),(\d*)$/, '$1.$2')
  let n = t ? Number(t) : NaN
  if (Number.isNaN(n)) n = parseFloat(t) // "12abc" while typing
  if (!Number.isFinite(n)) return NaN // "Infinity", "1e999": JSON would send it as null
  return integer ? Math.trunc(n) : n
}
