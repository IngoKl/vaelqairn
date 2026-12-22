/** One page of a list endpoint that reports how many items match in all (``{total, items}``). */
export interface Page<T> {
  total: number
  items: T[]
}

/**
 * Every item of a paged list: pages of ``pageSize`` until ``total`` is reached or a page comes back
 * short. Items are de-duplicated by ``id``, since a row added meanwhile shifts the later pages.
 */
export async function collectPages<T extends { id: string | number }>(fetchPage: (offset: number, limit: number) => Promise<Page<T>>, pageSize: number): Promise<Page<T>> {
  const seen = new Set<string | number>()
  const items: T[] = []
  for (let offset = 0; ; offset += pageSize) {
    const page = await fetchPage(offset, pageSize)
    for (const item of page.items) {
      if (seen.has(item.id)) continue
      seen.add(item.id)
      items.push(item)
    }
    if (page.items.length < pageSize || offset + pageSize >= page.total) return { total: page.total, items }
  }
}
