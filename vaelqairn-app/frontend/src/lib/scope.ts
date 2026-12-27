import type { ProjectScope } from '../api/types'

/** What an entry covers: one host, a domain with every host below it, or only the hosts below it. */
export type Reach = 'host' | 'domain' | 'subdomains'
export interface ScopeRow {
  host: string
  reach: Reach
}
/** A scope while it is edited: a domain with its subdomains is one row, though the server keeps two entries. */
export interface ScopeRows {
  hosts: ScopeRow[]
  excluded: ScopeRow[]
}

export const NO_SCOPE: ProjectScope = { hosts: [], excluded: [] }
export const NO_ROWS: ScopeRows = { hosts: [], excluded: [] }
export const REACHES: { value: Reach; label: string }[] = [
  { value: 'host', label: 'Only This Host' },
  { value: 'domain', label: 'Whole Domain' },
  { value: 'subdomains', label: 'Only Its Subdomains' },
]

const WILDCARD = '*.'

/** ``example.com`` and ``*.example.com`` → one row for the whole domain. */
export function toRows(entries: readonly string[]): ScopeRow[] {
  const rows: ScopeRow[] = []
  for (const entry of entries) {
    const below = entry.startsWith(WILDCARD)
    const host = below ? entry.slice(WILDCARD.length) : entry
    const known = rows.find((r) => r.host === host)
    if (known) known.reach = known.reach === (below ? 'subdomains' : 'host') ? known.reach : 'domain'
    else rows.push({ host, reach: below ? 'subdomains' : 'host' })
  }
  return rows
}

/** A typed or pasted address without what is not part of a host: ``https://App.example.com/start`` → ``app.example.com``. */
function hostOf(text: string): string {
  const host = text.trim().toLowerCase()
  if (!/^https?:\/\//.test(host)) return host
  return URL.canParse(host) ? new URL(host).host : host
}

/** The entries of rows, without empty ones. A wildcard typed by hand counts as what it says. */
export function fromRows(rows: readonly ScopeRow[]): string[] {
  const entries = rows.flatMap(({ host: typed, reach }) => {
    const host = hostOf(typed)
    if (!host) return []
    if (host.startsWith(WILDCARD)) return reach === 'domain' ? [host.slice(WILDCARD.length), host] : [host]
    return [...(reach === 'subdomains' ? [] : [host]), ...(reach === 'host' ? [] : [WILDCARD + host])]
  })
  return [...new Set(entries)]
}

export const rowsOf = (scope: ProjectScope | undefined): ScopeRows => ({ hosts: toRows(scope?.hosts ?? []), excluded: toRows(scope?.excluded ?? []) })
export const scopeOf = (rows: ScopeRows): ProjectScope => ({ hosts: fromRows(rows.hosts), excluded: fromRows(rows.excluded) })

/** A row once its field is left: the host alone, and a typed wildcard as the choice beside it. */
export function tidyRow({ host: typed, reach }: ScopeRow): ScopeRow {
  const host = hostOf(typed)
  return host.startsWith(WILDCARD) ? { host: host.slice(WILDCARD.length), reach: reach === 'domain' ? 'domain' : 'subdomains' } : { host, reach }
}

/** Several hosts pasted into one row become a row each; ``null``: it is only one. */
export function pastedRows(text: string, reach: Reach): ScopeRow[] | null {
  const hosts = text.split(/[\s,;]+/).filter(Boolean)
  return hosts.length > 1 ? hosts.map((host) => tidyRow({ host, reach })) : null
}

const NAME = /^(\*\.)?(\[[0-9a-f:.]+\]|[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?)(:\d{1,5})?$/u

/** Why rows are not usable yet; empty when they are. The server checks the rest. */
export function rowsProblem({ hosts, excluded }: ScopeRows): string {
  const wrong = [...hosts, ...excluded].map((r) => hostOf(r.host)).find((h) => h && !NAME.test(h))
  return wrong ? `“${wrong}” is not a host. Write app.example.com or localhost:3000.` : ''
}

/** What a scope with these many hosts and exceptions does, beside its heading. */
export function scopeSummary(hosts: number, excluded: number): string {
  if (hosts) return 'only these hosts are tested'
  return excluded ? 'everything but the exceptions may be tested' : 'optional: the domains that may be tested'
}

/** Entries in words: "example.com with all subdomains, app.other.com". */
export function inWords(entries: readonly string[]): string {
  return toRows(entries)
    .map((r) => (r.reach === 'host' ? r.host : r.reach === 'domain' ? `${r.host} with all subdomains` : `subdomains of ${r.host}`))
    .join(', ')
}
