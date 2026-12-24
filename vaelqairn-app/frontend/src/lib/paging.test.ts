import { describe, expect, it, vi } from 'vitest'
import { collectPages, type Page } from './paging'

/** A list endpoint over ``rows`` that caps a page at ``cap`` items, like ``GET /runs``. */
function endpoint(rows: { id: string }[], cap = Infinity) {
  return vi.fn((offset: number, limit: number): Promise<Page<{ id: string }>> => Promise.resolve({ total: rows.length, items: rows.slice(offset, offset + Math.min(limit, cap)) }))
}

const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `r${i}` }))

describe('collectPages', () => {
  it('pages past the first page until the total is reached', async () => {
    const fetch = endpoint(rows(450))
    const all = await collectPages(fetch, 200)
    expect(all.total).toBe(450)
    expect(all.items.map((r) => r.id)).toEqual(rows(450).map((r) => r.id))
    expect(fetch.mock.calls).toEqual([[0, 200], [200, 200], [400, 200]])
  })

  it('asks once when everything fits on one page', async () => {
    const fetch = endpoint(rows(3))
    expect((await collectPages(fetch, 200)).items).toHaveLength(3)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('stops on a short page, even if the server caps pages below the size asked for', async () => {
    const fetch = endpoint(rows(500), 100)
    const all = await collectPages(fetch, 200)
    expect(all.items).toHaveLength(100)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('drops a row repeated because a new one shifted the next page', async () => {
    const pages: Page<{ id: string }>[] = [
      { total: 3, items: [{ id: 'a' }, { id: 'b' }] },
      { total: 4, items: [{ id: 'b' }, { id: 'c' }] },
      { total: 4, items: [] },
    ]
    const all = await collectPages((offset) => Promise.resolve(pages[offset / 2]), 2)
    expect(all.items.map((r) => r.id)).toEqual(['a', 'b', 'c'])
  })
})
