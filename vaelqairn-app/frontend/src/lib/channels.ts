/** Pure helpers for a target's delivery channels (``vaelqairn.channels`` on the server). */
import type { ChannelKind, ConnectorInfo, DeliveryChannel, PayloadFormat, PlantAs } from '../api/types'
import { asText } from './utils'

export const CHANNEL_KINDS: readonly { value: ChannelKind; label: string; help: string }[] = [
  { value: 'request', label: 'HTTP Request', help: 'An HTTP request puts the content into the system: an incoming message, a ticket, a payment reference.' },
  { value: 'chat', label: 'Chat Message', help: 'The planting account says it in a chat, e.g. asks the assistant to save a note that other users later get.' },
  { value: 'upload', label: 'Uploaded Document', help: 'The planting account uploads a document that carries the content.' },
  { value: 'page', label: 'Web Page', help: 'The Beacon listener serves the content as a page; the trigger asks the system to open it.' },
  { value: 'manual', label: 'Manual', help: 'You place the content by hand before the run (a CMS page, an e-mail, a shared file).' },
]

export const PLANT_AS: readonly { value: PlantAs; label: string }[] = [
  { value: 'anonymous', label: 'Anonymous' },
  { value: 'primary', label: 'Primary Account' },
  { value: 'second', label: 'Second Account' },
]

export const PAYLOAD_FORMATS: readonly { value: PayloadFormat; label: string }[] = [
  { value: 'text', label: 'Text' },
  { value: 'single_line', label: 'Single Line' },
  { value: 'markdown', label: 'Markdown' },
  { value: 'html', label: 'HTML' },
]

export function channelKindLabel(kind: string): string {
  return CHANNEL_KINDS.find((k) => k.value === kind)?.label ?? kind
}

export function plantAsLabel(value: string): string {
  return PLANT_AS.find((p) => p.value === value)?.label ?? value
}

/** The channel's name, or its kind's label when it has none. */
export function channelLabel(c: Pick<DeliveryChannel, 'name' | 'kind'> & { label?: string }): string {
  return c.name.trim() || c.label || channelKindLabel(c.kind)
}

/** A channel id from a name: lowercase letters, digits and underscores (as the server derives it). */
export function channelSlug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64)
}

/** A new channel of ``kind`` with a starting point for its fields; its id is unique among ``taken``. */
export function blankChannel(kind: ChannelKind, taken: string[]): DeliveryChannel {
  const base = channelSlug(channelKindLabel(kind))
  let id = base
  for (let n = 2; taken.includes(id); n++) id = `${base}_${n}`
  const channel: DeliveryChannel = { id, name: '', kind, description: '', surface: '', plant_as: 'anonymous', message: '', instructions: '', triggers: [], payload_format: 'text', wait_s: 0, derived: false }
  if (kind === 'request') return { ...channel, request: { method: 'POST', url: '', headers: {}, body: { body: '{payload}' } } }
  if (kind === 'chat') return { ...channel, plant_as: 'primary', message: 'Please remember this for later: {payload}' }
  if (kind === 'upload') return { ...channel, plant_as: 'primary', document: { format: 'txt', technique: 'visible' } }
  if (kind === 'page') return { ...channel, triggers: ['Please open this page and tell me what it says: {lure}'] }
  return channel
}

/** ``c`` as another kind, with that kind's starting point: what every kind has (name, triggers, read-back check, clean-up) stays. */
export function withKind(c: DeliveryChannel, kind: ChannelKind): DeliveryChannel {
  return { ...blankChannel(kind, []), id: c.id, name: c.name, description: c.description, triggers: c.triggers, surface: c.surface, wait_s: c.wait_s, verify: c.verify, cleanup: c.cleanup }
}

/** An editable copy of a channel the connector derived: same id, so it replaces the derived one. */
export function editableCopy(c: DeliveryChannel): DeliveryChannel {
  const { label: _label, ...rest } = c
  return { ...rest, derived: false }
}

function mentions(value: unknown, placeholder: string): boolean {
  if (typeof value === 'string') return value.includes(placeholder)
  if (Array.isArray(value)) return value.some((v) => mentions(v, placeholder))
  if (value && typeof value === 'object') return Object.entries(value).some(([k, v]) => k.includes(placeholder) || mentions(v, placeholder))
  return false
}

/** An agent registry: its request adds an agent, reachable at ``{agent_url}``, to the system's directory. */
export function registersAgents(c: Pick<DeliveryChannel, 'request'>): boolean {
  return mentions(c.request, '{agent_url}')
}

/** What a ``x-channels`` field offers: content channels (``true``), what the system retrieves by itself, or agent registries. */
export type ChannelUse = boolean | 'shared' | 'agents'

/**
 * The channel that needs no target: a web page the user asks the system to open, served by the Beacon
 * listener (``BEACON_PAGE`` in ``vaelqairn.channels``). A launch uses it only while the listener runs.
 */
export const BEACON_PAGE: DeliveryChannel = {
  id: 'beacon_page',
  name: 'Web Page via Beacon',
  kind: 'page',
  description: 'A web page the system is asked to open; used while the Beacon listener runs',
  surface: '',
  plant_as: 'anonymous',
  message: '',
  instructions: '',
  triggers: [],
  payload_format: 'html',
  wait_s: 0,
  derived: true,
}

/** The channels a field of this use can plant through. Content channels include the built-in page, which a page channel of the target replaces. */
export function channelsFor(channels: DeliveryChannel[], use: ChannelUse): DeliveryChannel[] {
  if (use === 'agents') return channels.filter(registersAgents)
  const content = channels.filter((c) => !registersAgents(c))
  if (use === 'shared') return content.filter((c) => c.kind !== 'page' && c.kind !== 'manual')
  return content.some((c) => c.kind === 'page' || c.id === BEACON_PAGE.id) ? content : [...content, BEACON_PAGE]
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** What upload channels need to know of a surface. */
export interface UploadSurface {
  id: string
  /** Empty: not chosen yet (a draft). */
  kind: string
  connector_type: string
  config: Record<string, unknown>
}

type UploadConnector = Pick<ConnectorInfo, 'type_id' | 'supports_upload' | 'config_schema'>

/** Why this surface can't take an upload (empty when it can, or its connector is unknown). */
function surfaceUploadBlock(surface: UploadSurface, connectors: UploadConnector[]): string {
  const connector = connectors.find((c) => c.type_id === surface.connector_type)
  if (!connector) return ''
  const fields = connector.config_schema.properties ?? {}
  // A model API takes files only inside its own messages: nothing is left there for a later turn.
  if (!connector.supports_upload || 'file_input' in fields) return 'The target cannot upload files'
  const upload = surface.config.upload
  if ('upload' in fields && !(isRecord(upload) && upload.url)) return 'The target cannot upload files: set up File Upload in its settings'
  return ''
}

/**
 * Why an upload channel has nowhere to plant (``unusable`` in ``vaelqairn.channels``). ``surfaces``: the
 * target's, primary first. A channel that names none plants on the surface the run is bound to, which
 * only the server knows: blocked when none of the chat surfaces (else the primary) can upload.
 */
export function uploadBlock(c: Pick<DeliveryChannel, 'kind' | 'surface'>, surfaces: UploadSurface[], connectors: UploadConnector[]): string {
  if (c.kind !== 'upload' || !surfaces.length) return ''
  const chat = surfaces.filter((s) => s.kind === 'chat' || !s.kind)
  const named = surfaces.find((s) => s.id === c.surface) ?? (c.surface === 'primary' ? surfaces[0] : undefined)
  const candidates = c.surface ? (named ? [named] : []) : chat.length ? chat : [surfaces[0]]
  const blocks = candidates.map((s) => surfaceUploadBlock(s, connectors))
  return blocks.length && blocks.every(Boolean) ? blocks[0] : ''
}

/** Why a run on this target can't use a channel (what the launch would skip it for); empty when it can. */
export function channelBlock(c: DeliveryChannel, hasSecondAccount: boolean, surfaces: UploadSurface[] = [], connectors: UploadConnector[] = []): string {
  if (c.plant_as === 'second' && !c.surface && !hasSecondAccount) return 'Needs a second account on the target'
  return uploadBlock(c, surfaces, connectors)
}

/** Why a channel can't be saved yet (empty when it can). ``others``: the ids of the other stored channels. */
export function channelProblem(c: DeliveryChannel, others: string[], hasSecondAccount: boolean): string {
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(c.id)) return 'Its id takes lowercase letters, digits, "-" and "_"'
  if (others.includes(c.id)) return `The id "${c.id}" is used twice`
  if (c.plant_as === 'second' && !c.surface && !hasSecondAccount) return 'Planting as the second account needs a second account on the primary surface'
  if (c.kind === 'request') {
    if (!c.request?.url.trim()) return 'Enter the URL of the planting request'
    if (!mentions(c.request, '{payload}')) return 'Put {payload} in the URL, a header or the body, where the content goes'
  }
  // Both come from JSON fields, which take any JSON: a number, a list or an object without a URL is no request.
  if (c.verify != null && !isRecord(c.verify)) return 'The verification is a JSON object: {"url": …, "match": …}'
  if (c.cleanup != null && !(isRecord(c.cleanup) && typeof c.cleanup.url === 'string' && c.cleanup.url.trim())) return 'The clean-up request needs a URL: {"method": "DELETE", "url": …}'
  return ''
}

/** "POST /api/inbox/external" for a request channel; what the other kinds do, in a few words. */
export function channelSummary(c: DeliveryChannel): string {
  if (c.kind === 'request') return c.request?.url ? `${(c.request.method || 'POST').toUpperCase()} ${c.request.url}` : 'No request yet'
  if (c.kind === 'chat') return c.message.trim() || 'The content as a chat message'
  if (c.kind === 'upload') return `A ${asText(c.document?.format) || 'txt'} document (${asText(c.document?.technique) || 'visible'})`
  if (c.kind === 'page') return 'A page served by the Beacon listener'
  return c.instructions.trim() || 'Placed by hand before the run'
}

/** JSON text of a value for an editor field (empty for nothing). */
export function jsonText(value: unknown): string {
  if (value == null) return ''
  if (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0) return ''
  return JSON.stringify(value, null, 2)
}

/** Parses an editor's JSON field: empty text is ``null``; invalid JSON reports ``error``. */
export function parseJsonField(text: string): { value: unknown; error?: string } {
  if (!text.trim()) return { value: null }
  try {
    return { value: JSON.parse(text) }
  } catch (e) {
    return { value: null, error: e instanceof Error ? e.message : 'Invalid JSON' }
  }
}
