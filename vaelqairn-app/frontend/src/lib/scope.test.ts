import { describe, expect, it } from 'vitest'
import { fromRows, inWords, pastedRows, rowsProblem, scopeSummary, tidyRow, toRows } from './scope'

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
    for (const bad of ['example.com/orders', 'two words', 'a..b']) expect(rowsProblem(rows(bad)), bad).toContain('is not a host')
  })

  it('puts entries into words', () => {
    expect(inWords(['example.com', '*.example.com', 'app.other.com', '*.third.com'])).toBe('example.com with all subdomains, app.other.com, subdomains of third.com')
  })
})
