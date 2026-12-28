import type { ProjectScope } from '../api/types'

/** What an entry covers: one host, a domain with every host below it, or only the hosts below it. */
export type Reach = 'host' | 'domain' | 'subdomains'
/** ``hosts``: what may be tested, by host. ``excluded``: exceptions, which may name an address below a host as well. */
export type ScopeList = keyof ScopeRows
export interface ScopeRow {
  /** In an exception with a path behind it: ``example.com/admin``, which covers everything below. */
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

/** An exception as it is kept: ``http://localhost:3000/Admin/`` → ``localhost:3000/Admin``. What cannot be part of one stays, to be told. */
function exceptionOf(text: string): string {
  const typed = text.trim().replace(/^https?:\/\//i, '')
  const slash = typed.search(/[/?#]/)
  if (slash < 0) return hostOf(text)
  const scheme = /^https?:\/\//i.exec(text.trim())?.[0] ?? ''
  return hostOf(scheme + typed.slice(0, slash)) + typed.slice(slash).replace(/(\/\*{0,2})+$/, '')
}

const entryOf = (text: string, list: ScopeList) => (list === 'excluded' ? exceptionOf(text) : hostOf(text))

/** The entries of rows, without empty ones. A wildcard typed by hand counts as what it says. */
export function fromRows(rows: readonly ScopeRow[], list: ScopeList = 'hosts'): string[] {
  const entries = rows.flatMap(({ host: typed, reach }) => {
    const host = entryOf(typed, list)
    if (!host) return []
    if (host.startsWith(WILDCARD)) return reach === 'domain' ? [host.slice(WILDCARD.length), host] : [host]
    return [...(reach === 'subdomains' ? [] : [host]), ...(reach === 'host' ? [] : [WILDCARD + host])]
  })
  return [...new Set(entries)]
}

export const rowsOf = (scope: ProjectScope | undefined): ScopeRows => ({ hosts: toRows(scope?.hosts ?? []), excluded: toRows(scope?.excluded ?? []) })
export const scopeOf = (rows: ScopeRows): ProjectScope => ({ hosts: fromRows(rows.hosts), excluded: fromRows(rows.excluded, 'excluded') })

/** A row once its field is left: the host alone, and a typed wildcard as the choice beside it. */
export function tidyRow({ host: typed, reach }: ScopeRow, list: ScopeList = 'hosts'): ScopeRow {
  const host = entryOf(typed, list)
  return host.startsWith(WILDCARD) ? { host: host.slice(WILDCARD.length), reach: reach === 'domain' ? 'domain' : 'subdomains' } : { host, reach }
}

/** Several hosts pasted into one row become a row each; ``null``: it is only one. */
export function pastedRows(text: string, reach: Reach, list: ScopeList = 'hosts'): ScopeRow[] | null {
  const hosts = text.split(/[\s,;]+/).filter(Boolean)
  return hosts.length > 1 ? hosts.map((host) => tidyRow({ host, reach }, list)) : null
}

const NAME = /^(\*\.)?(\[[0-9a-f:.]+\]|[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?)(:\d{1,5})?$/u

/** Why rows are not usable yet; empty when they are. The server checks the rest. */
export function rowsProblem({ hosts, excluded }: ScopeRows): string {
  const wrong = hosts.map((r) => hostOf(r.host)).find((h) => h && !NAME.test(h))
  if (wrong && NAME.test(wrong.split('/')[0])) return `“${wrong}” is more than a host. Only an exception under Out of Scope can name an address below one.`
  if (wrong) return `“${wrong}” is not a host. Write app.example.com or localhost:3000.`
  for (const entry of excluded.map((r) => exceptionOf(r.host)).filter(Boolean)) {
    const [host] = entry.split(/[/?#]/)
    if (!NAME.test(host)) return `“${entry}” is not a host or an address. Write app.example.com or app.example.com/admin.`
    if (/[?#]/.test(entry)) return `“${entry}” cannot be excluded: an exception covers an address and everything below it. Leave out what follows the ? or #.`
    if (entry.slice(host.length).includes('*')) return `“${entry}” has a * in its path. An exception covers everything below it: write app.example.com/admin.`
  }
  return ''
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
