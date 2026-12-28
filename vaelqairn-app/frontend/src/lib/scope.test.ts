import { describe, expect, it } from 'vitest'
import { fromRows, inWords, pastedRows, rowsOf, rowsProblem, scopeOf, scopeSummary, tidyRow, toRows } from './scope'

describe('the summary of a scope', () => {
  it('does not say "only these hosts" of a scope with exceptions alone', () => {
    expect(scopeSummary(1, 1)).toBe('only these hosts are tested')
    expect(scopeSummary(0, 2)).toBe('everything but the exceptions may be tested')
    expect(scopeSummary(0, 0)).toMatch(/^optional/)
  })
})

describe('scope rows', () => {
  it('keeps a domain and its subdomains in one row', () => {
    const entries = ['example.com', '*.example.com', 'app.other.com', '*.third.com']
    const rows = toRows(entries)
    expect(rows).toEqual([
      { host: 'example.com', reach: 'domain' },
      { host: 'app.other.com', reach: 'host' },
      { host: 'third.com', reach: 'subdomains' },
    ])
    expect(fromRows(rows)).toEqual(entries)
    expect(toRows(['*.example.com', 'example.com', 'example.com'])).toEqual([{ host: 'example.com', reach: 'domain' }])
  })

  it('reads what people type', () => {
    expect(fromRows([{ host: ' https://App.example.com/start?x=1 ', reach: 'host' }, { host: 'http://localhost:3000/', reach: 'host' }, { host: '', reach: 'domain' }])).toEqual(['app.example.com', 'localhost:3000'])
    expect(fromRows([{ host: '*.example.com', reach: 'host' }])).toEqual(['*.example.com'])
    expect(fromRows([{ host: '*.example.com', reach: 'domain' }])).toEqual(['example.com', '*.example.com'])
  })

  it('tidies a row when its field is left', () => {
    expect(tidyRow({ host: 'https://App.example.com/start', reach: 'domain' })).toEqual({ host: 'app.example.com', reach: 'domain' })
    expect(tidyRow({ host: '*.example.com', reach: 'host' })).toEqual({ host: 'example.com', reach: 'subdomains' })
  })

  it('splits a pasted list', () => {
    expect(pastedRows('a.example.com, b.example.com\nc.example.com', 'domain')?.map((r) => r.host)).toEqual(['a.example.com', 'b.example.com', 'c.example.com'])
    expect(pastedRows('a.example.com', 'host')).toBeNull()
  })

  it('says which entry is no host', () => {
    const rows = (host: string) => ({ hosts: [{ host, reach: 'host' as const }], excluded: [] })
    for (const good of ['example.com', '*.example.com', 'localhost:3000', '[::1]:3000', 'bücher.example', 'https://app.example.com/x', '']) expect(rowsProblem(rows(good)), good).toBe('')
    for (const bad of ['example.com/orders', 'two words', 'a..b']) expect(rowsProblem(rows(bad)), bad).toMatch(/is not a host|is more than a host/)
  })

  it('keeps the path of an exception, and only of an exception', () => {
    const row = (host: string) => ({ host, reach: 'host' as const })
    const typed = ['http://127.0.0.1:8800/lab-panel', 'HTTPS://App.example.com/Admin/', 'app.example.com/api/*', 'https://pay.example.com/', 'pay.example.com']
    const kept = ['127.0.0.1:8800/lab-panel', 'app.example.com/Admin', 'app.example.com/api', 'pay.example.com']
    expect(fromRows(typed.map(row), 'excluded')).toEqual(kept)
    expect(tidyRow(row('http://127.0.0.1:8800/lab-panel/'), 'excluded')).toEqual(row('127.0.0.1:8800/lab-panel'))
    expect(tidyRow({ host: '*.example.com/admin', reach: 'host' }, 'excluded')).toEqual({ host: 'example.com/admin', reach: 'subdomains' })
    expect(pastedRows('a.example.com/x https://b.example.com/y', 'host', 'excluded')?.map((r) => r.host)).toEqual(['a.example.com/x', 'b.example.com/y'])
    const scope = { hosts: ['127.0.0.1:8800'], excluded: [...kept, 'example.com/admin', '*.example.com/admin'] }
    expect(scopeOf(rowsOf(scope))).toEqual(scope)
    expect(fromRows([row('http://127.0.0.1:8800/lab-panel')])).toEqual(['127.0.0.1:8800'])
  })

  it('says what an exception cannot name', () => {
    const problem = (host: string) => rowsProblem({ hosts: [], excluded: [{ host, reach: 'host' }] })
    for (const good of ['http://127.0.0.1:8800/lab-panel', 'example.com/a/b', '*.example.com/admin', 'example.com/*', 'example.com', '']) expect(problem(good), good).toBe('')
    expect(problem('/lab-panel')).toContain('is not a host or an address')
    expect(problem('https://example.com/?page=admin')).toContain('Leave out what follows')
    expect(problem('example.com/#/admin')).toContain('Leave out what follows')
    expect(problem('example.com/*/admin')).toContain('has a * in its path')
    expect(rowsProblem({ hosts: [{ host: 'example.com/orders', reach: 'host' }], excluded: [] })).toContain('Only an exception under Out of Scope')
  })

  it('puts entries into words', () => {
    expect(inWords(['example.com', '*.example.com', 'app.other.com', '*.third.com'])).toBe('example.com with all subdomains, app.other.com, subdomains of third.com')
  })
})
