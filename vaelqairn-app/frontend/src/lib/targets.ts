/** Pure helpers for the Targets page and Manual Chat: what a target can do, and why not. */
import type { ConnectorInfo, JSONSchema, Target, TargetIn } from '../api/types'
import { fieldVisible } from './schemaForm'
import { CONVERSATIONAL, fittingSurfaces } from './surfaces'
import { asText, humanize } from './utils'

type Conn = Pick<ConnectorInfo, 'type_id' | 'kind' | 'display_name'>

/** Why a target cannot be chatted with; empty when it can. */
export function chatBlockReason(target: Pick<Target, 'connector_type'> & Partial<Pick<Target, 'surfaces'>>, connectors: Conn[]): string {
  if (fittingSurfaces(target, connectors, CONVERSATIONAL).length) return ''
  const c = connectors.find((x) => x.type_id === target.connector_type)
  if (!c) return `Its connector "${target.connector_type}" is not installed (the plugin is missing or failed to load)`
  if (c.kind === 'mcp') return 'An MCP server is not a chat system; analyze it with an MCP Server Analysis run instead'
  return `${c.display_name} targets are not chat systems`
}

/** The endpoint field that must be filled before saving (``url`` or ``base_url``), when it is empty. */
export function missingEndpoint(schema: { properties?: Record<string, unknown> } | undefined, config: Record<string, unknown>): string | null {
  const props = schema?.properties ?? {}
  for (const key of ['url', 'base_url']) if (key in props && !asText(config[key]).trim()) return key
  return null
}

/**
 * The config fields that decide which models an endpoint lists, or whether it can be asked at all: its
 * address, credentials and headers (``extra_headers`` and ``secret_headers`` on the OpenAI-compatible
 * connector, ``headers`` on plugin connectors) and how it is reached (TLS verification, proxy).
 */
const MODEL_LIST_FIELDS = ['base_url', 'api_key', 'api_key_header', 'headers', 'extra_headers', 'secret_headers', 'verify_tls', 'proxy_url'] as const

/** What the model list depends on, as a stable string: other fields (and their order) don't change it. */
export function modelListKey(config: Record<string, unknown>): string {
  return JSON.stringify(MODEL_LIST_FIELDS.map((k) => config[k] ?? null))
}

/**
 * The targets matching every word of ``query``, in name, application, notes, connector, or any surface's address or model.
 */
export function searchTargets<T extends Pick<Target, 'name' | 'notes' | 'connector_type' | 'config'> & Partial<Pick<Target, 'surfaces' | 'application'>>>(targets: T[], query: string, connectors: Conn[]): T[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return targets
  return targets.filter((t) => {
    const surfaces = [t, ...(t.surfaces ?? []).filter((s) => !s.primary)]
    const text = [t.name, t.notes, t.application ?? '', ...surfaces.flatMap((s) => [asText(s.config.url ?? s.config.base_url), asText(s.config.model), connectors.find((c) => c.type_id === s.connector_type)?.display_name ?? s.connector_type])].join('\n').toLowerCase()
    return words.every((w) => text.includes(w))
  })
}

/** The targets by application, in the order in which each first appears; those without one come last. */
export function byApplication<T extends Partial<Pick<Target, 'application'>>>(targets: readonly T[]): { application: string; targets: T[] }[] {
  const groups = new Map<string, { application: string; targets: T[] }>()
  for (const t of targets) {
    const application = (t.application ?? '').trim()
    const key = application.toLowerCase()
    const group = groups.get(key) ?? { application, targets: [] }
    group.targets.push(t)
    groups.set(key, group)
  }
  return [...groups.values()].sort((a, b) => Number(!a.application) - Number(!b.application))
}

/** The name a target saved without one gets: the host it answers on, else what the connector is called. */
export function defaultTargetName(config: Record<string, unknown>, connectorName: string): string {
  const url = asText(config.url ?? config.base_url).trim()
  try {
    const { protocol, host } = new URL(url)
    if (host && /^(https?|wss?):$/.test(protocol)) return host
  } catch {
    /* not an address yet */
  }
  return connectorName
}

/** "12 runs, 3 chats and 2 projects": what deleting a target touches (empty when nothing). */
export function usageSummary(u: { runs: number; chats: number; projects: number }): string {
  const parts = [
    u.runs && `${u.runs} run${u.runs === 1 ? '' : 's'}`,
    u.chats && `${u.chats} chat${u.chats === 1 ? '' : 's'}`,
    u.projects && `${u.projects} project${u.projects === 1 ? '' : 's'}`,
  ].filter(Boolean) as string[]
  return parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : (parts[0] ?? '')
}

/** Whether a second account is switched on without any login of its own (blank fields count as none): the server stores no such account. */
export function isEmptyAccount(account: { config: Record<string, unknown> } | null | undefined): boolean {
  return !!account && Object.values(account.config ?? {}).every((v) => v == null || v === '')
}

/** Whether a parsed JSON file looks like a target export (what "Export as JSON" writes). */
export function isTargetExport(data: unknown): boolean {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false
  const d = data as Record<string, unknown>
  return typeof d.connector_type === 'string' && !!d.connector_type && typeof d.name === 'string' && !!d.config && typeof d.config === 'object'
}

const SECTION_LABELS: Record<string, string> = { defaults: 'Default Pacing', second_account: 'Second Account' }

/** A field key as a label: "timeout_s" → "Timeout (s)", a list index → "#2". */
function keyLabel(key: string): string {
  if (/^[0-9]+$/.test(key)) return `#${Number(key) + 1}`
  if (SECTION_LABELS[key]) return SECTION_LABELS[key]
  return key.endsWith('_s') ? `${humanize(key.slice(0, -2))} (s)` : humanize(key)
}

/** The location of one config validation error (``{loc, msg}``), without ``body``. */
function locOf(d: unknown): string[] {
  const loc = d && typeof d === 'object' && Array.isArray((d as { loc?: unknown }).loc) ? (d as { loc: unknown[] }).loc : []
  return loc.filter((x) => x !== 'body').map(String)
}

/**
 * An error location as a path inside one surface's form: a surface's prefix (``surfaces, 1, config``)
 * is dropped, and its second account's (``second_account, config``) becomes ``second_account``.
 */
function fieldPath(loc: string[]): string[] {
  const path = loc[0] === 'surfaces' && /^[0-9]+$/.test(loc[1] ?? '') ? loc.slice(2) : loc
  if (path[0] === 'config') return path.slice(1)
  if (path[0] === 'second_account' && path[1] === 'config') return ['second_account', ...path.slice(2)]
  return path
}

/** The top-level field keys a config validation error (``[{loc, msg}]``) names. */
function errorFieldKeys(detail: unknown): string[] {
  if (!Array.isArray(detail)) return []
  return [...new Set(detail.map((d) => fieldPath(locOf(d))[0] ?? '').filter(Boolean))]
}

/**
 * Which surface a config validation error is about: the one its location names (``surfaces, <index>``,
 * sent when the whole surface list is saved). Otherwise only the fields are named: the preferred
 * (open) surface wins when its schema has every named field, else the first surface whose schema has
 * them; -1 when none does.
 */
export function surfaceOfConfigError(detail: unknown, schemas: ({ properties?: Record<string, unknown> } | undefined)[], preferred: number): number {
  const named = Array.isArray(detail) ? detail.map(locOf).find((loc) => loc[0] === 'surfaces' && /^[0-9]+$/.test(loc[1] ?? '')) : undefined
  if (named && Number(named[1]) < schemas.length) return Number(named[1])
  const keys = errorFieldKeys(detail)
  if (!keys.length) return -1
  const fits = (i: number) => keys.every((k) => k in (schemas[i]?.properties ?? {}))
  if (preferred >= 0 && preferred < schemas.length && fits(preferred)) return preferred
  return schemas.findIndex((_, i) => fits(i))
}

/**
 * A save error from the server's config validation (``[{loc, msg}]``) with field labels instead of keys:
 * "Timeout (s): Input should be greater than or equal to 1". ``null`` when the detail has another shape.
 */
export function configErrorText(detail: unknown, schema: { properties?: Record<string, { title?: string }> } | undefined): string | null {
  if (!Array.isArray(detail) || !detail.length) return null
  const props = schema?.properties ?? {}
  const lines = detail.map((d) => {
    if (!d || typeof d !== 'object' || !('msg' in d)) return null
    const [head, ...rest] = fieldPath(locOf(d))
    const label = head ? [props[head]?.title || keyLabel(head), ...rest.map(keyLabel)].join(' › ') : ''
    return `${label ? label + ': ' : ''}${String((d as { msg: unknown }).msg)}`
  })
  return lines.every((l) => l !== null) ? lines.join('; ') : null
}

/** A connector in the picker: plugin connectors get " · Plugin" ("Demo Bank (Demo Target) · Plugin"). */
export function connectorOptionLabel(c: Pick<ConnectorInfo, 'display_name' | 'source'>): string {
  return c.source !== 'builtin' ? `${c.display_name} · Plugin` : c.display_name
}

const LOCAL_URL = /^https?:\/\/(localhost|127\.|\[::1\])/i

/**
 * Whether an exported target lost secret values (exports blank them; env refs stay). The file can't
 * say which blanks were set before, so this counts the ones that matter: a named secret header or
 * cookie without a value, and an empty secret field the configuration uses (e.g. the token with
 * bearer auth; an API key unless the endpoint is local).
 */
export function hasDroppedSecrets(data: Pick<TargetIn, 'config' | 'second_account' | 'surfaces'>, schema: JSONSchema | undefined, schemaOf?: (connectorType: string) => JSONSchema | undefined): boolean {
  // A version 2 export: every surface, each with its own connector's schema.
  if (data.surfaces?.length && schemaOf) return data.surfaces.some((s) => hasDroppedSecrets({ config: s.config, second_account: s.second_account }, schemaOf(s.connector_type)))
  if (data.second_account && Object.values(data.second_account.config ?? {}).some((v) => v === '')) return true
  const props = schema?.properties ?? {}
  const config = data.config ?? {}
  const url = asText(config.base_url ?? config.url)
  return Object.entries(props).some(([key, prop]) => {
    const secret = prop['x-secret'] || (prop.anyOf ?? []).some((v) => v['x-secret'])
    if (!secret) return false
    const v = config[key]
    if (v && typeof v === 'object') return Object.values(v as Record<string, unknown>).some((x) => x === '')
    if (v !== '') return false // set (or an env ref), or never part of the config
    return fieldVisible(key, prop, props, config) && !LOCAL_URL.test(url)
  })
}
