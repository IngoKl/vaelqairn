/** What an import file would do once its target is used: shown before it is saved. */
export interface ImportSummary {
  /** Every host (scheme and authority) the file names, in order of appearance. */
  hosts: string[]
  /** The environment variables it reads and where each value is sent. */
  env: { name: string; to: string[] }[]
  /** Requests sent besides the chat message itself: logins, uploads, delivery channels. */
  requests: { label: string; request: string }[]
  /** Some connection skips the TLS certificate check. */
  unverifiedTls: boolean
}

export const DEFAULT_ADDRESS = "the connector's default address"

type Json = Record<string, unknown>

const isJson = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v)

const ENV_RE = /\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}/g
const URL_KEY = /(url|uri|endpoint|host|server|origin)/i
// Request bodies are data: an address in them is not one Vaelqairn connects to.
const BODY_KEYS = new Set(['body', 'body_template', 'history_item'])

/** ``scheme://host:port`` as written (without a user name), or the reference that supplies the address. */
function hostOf(url: string): string | null {
  const s = url.trim()
  const m = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*)/i.exec(s)
  if (m) return m[1].toLowerCase() + m[2].slice(m[2].lastIndexOf('@') + 1)
  const ref = /^\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}/.exec(s)
  return ref ? `the address in ${ref[1]}` : null
}

function walk(value: unknown, visit: (s: string, key: string, inBody: boolean) => void, key = '', inBody = false): void {
  if (typeof value === 'string') visit(value, key, inBody)
  else if (Array.isArray(value)) for (const v of value) walk(v, visit, key, inBody)
  else if (isJson(value)) for (const [k, v] of Object.entries(value)) walk(v, visit, k, inBody || BODY_KEYS.has(k))
}

function hostsIn(value: unknown): string[] {
  const out = new Set<string>()
  walk(value, (s, key, inBody) => {
    const host = !inBody && URL_KEY.test(key) ? hostOf(s) : null
    if (host) out.add(host)
  })
  return [...out]
}

function envIn(value: unknown): string[] {
  const out = new Set<string>()
  walk(value, (s) => {
    for (const m of s.matchAll(ENV_RE)) out.add(m[1])
  })
  return [...out]
}

const requestLine = (r: unknown): string | null =>
  isJson(r) && typeof r.url === 'string' && r.url ? `${typeof r.method === 'string' ? r.method : 'POST'} ${r.url}` : null

function requestsOf(config: unknown, where: string): ImportSummary['requests'] {
  if (!isJson(config)) return []
  const steps: [string, unknown][] = [
    ...(Array.isArray(config.setup_requests) ? config.setup_requests : []).map((r): [string, unknown] => ['Login or Setup', r]),
    ['Session Start', config.session_init],
    ['Clear Conversation', config.clear_request],
    ['Upload', config.upload],
    ['Follow-Up', config.followup],
    ['Next Message', config.next_message],
    ['Next Message Follow-Up', isJson(config.next_message) ? config.next_message.followup : null],
  ]
  return steps.flatMap(([label, r]) => {
    const request = requestLine(r)
    return request ? [{ label: where ? `${label} (${where})` : label, request }] : []
  })
}

/** Reads the raw file, so it copes with fields of any shape. */
export function describeImport(data: unknown): ImportSummary {
  const d: Json = isJson(data) ? data : {}
  const surfaces = (Array.isArray(d.surfaces) ? d.surfaces : []).filter(isJson)
  const channels = (Array.isArray(d.channels) ? d.channels : []).filter(isJson)
  const text = (v: unknown) => (typeof v === 'string' ? v : '')

  const primary = { where: '', part: { config: d.config, second_account: d.second_account } as unknown }
  const sections = [
    primary,
    ...surfaces.map((s, i) => ({ where: text(s.name) || text(s.kind) || `Surface ${i + 1}`, part: s })),
  ]
  const primaryHosts = hostsIn(primary.part)
  const allHosts = [...new Set(sections.flatMap((s) => hostsIn(s.part)))]

  const env = new Map<string, Set<string>>()
  const sends = (part: unknown, to: string[]) => {
    for (const name of envIn(part)) {
      const known = env.get(name) ?? new Set<string>()
      for (const host of to.length ? to : [DEFAULT_ADDRESS]) known.add(host)
      env.set(name, known)
    }
  }
  for (const s of sections) {
    const own = hostsIn(s.part)
    sends(s.part, own.length ? own : primaryHosts)
  }

  const requests = [
    ...requestsOf(d.config, ''),
    // The primary surface repeats the top-level configuration.
    ...surfaces.filter((s) => !s.primary).flatMap((s) => requestsOf(s.config, text(s.name) || text(s.kind))),
  ]
  for (const c of channels) {
    const name = text(c.name) || text(c.kind) || 'Channel'
    const own = hostsIn({ request: c.request, cleanup: c.cleanup, verify: c.verify })
    // A relative channel address goes to the channel's surface, or to whichever one a run uses.
    const to = own.length ? own : allHosts
    sends(c, to)
    for (const host of own) if (!allHosts.includes(host)) allHosts.push(host)
    for (const [label, r] of [['Plant', c.request], ['Check', c.verify], ['Clean Up', c.cleanup]] as const) {
      const request = requestLine(r)
      if (request) requests.push({ label: `${label} (${name})`, request })
    }
  }

  let unverifiedTls = false
  const checkTls = (part: unknown) => {
    if (isJson(part) && isJson(part.config) && part.config.verify_tls === false) unverifiedTls = true
  }
  checkTls(d)
  surfaces.forEach(checkTls)

  return { hosts: allHosts, env: [...env].map(([name, to]) => ({ name, to: [...to] })), requests, unverifiedTls }
}
