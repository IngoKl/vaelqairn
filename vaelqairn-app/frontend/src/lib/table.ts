/** Filtering and sorting for DataTable (pure, so it can be tested). */
import { asText } from './utils'

const OPS = '>=|<=|!=|>|<|='

/**
 * One column filter: ``>500``, ``<= 0.5``, ``!=0``, ``=200`` compare numbers (empty cells and text
 * never match); ``!text`` excludes; anything else is a case-insensitive substring match.
 */
export function matchFilter(v: unknown, f: string): boolean {
  const q = f.trim()
  if (!q) return true
  const m = new RegExp(`^(${OPS})\\s*(-?(?:\\d+\\.?\\d*|\\.\\d+)(?:e[+-]?\\d+)?)$`, 'i').exec(q)
  if (m) {
    if (typeof v !== 'number' || Number.isNaN(v)) return false
    const n = Number(m[2])
    switch (m[1]) {
      case '>':
        return v > n
      case '<':
        return v < n
      case '>=':
        return v >= n
      case '<=':
        return v <= n
      case '!=':
        return v !== n
      default:
        return v === n
    }
  }
  // An operator still being typed ("!", ">", ">= -") doesn't hide every row yet.
  if (new RegExp(`^(!|(${OPS})\\s*-?\\.?)$`).test(q)) return true
  if (q.startsWith('!')) return !asText(v).toLowerCase().includes(q.slice(1).toLowerCase())
  return asText(v).toLowerCase().includes(q.toLowerCase())
}

const isEmpty = (v: unknown) => v === null || v === undefined || v === '' || (typeof v === 'number' && Number.isNaN(v))

function compare(a: unknown, b: unknown): number {
  if (a === b) return 0
  if (typeof a === 'number' && typeof b === 'number') return a - b
  if (typeof a === 'boolean' && typeof b === 'boolean') return a ? -1 : 1
  return asText(a).localeCompare(asText(b), undefined, { numeric: true })
}

/** Sort rows by a value: empty values (null, "", NaN) last in either direction; ties keep their order. */
export function sortRows<T>(rows: T[], value: (row: T) => unknown, dir: 'asc' | 'desc'): T[] {
  const sign = dir === 'asc' ? 1 : -1
  return rows
    .map((row, i) => ({ row, i, v: value(row) }))
    .sort((a, b) => {
      const ea = isEmpty(a.v)
      const eb = isEmpty(b.v)
      if (ea || eb) return ea === eb ? a.i - b.i : ea ? 1 : -1
      return compare(a.v, b.v) * sign || a.i - b.i
    })
    .map((x) => x.row)
}

/**
 * The selection without the keys that are no longer visible (``null`` when it has none to drop), so
 * bulk actions never reach rows a search or filter hides.
 */
export function visibleSelection<K>(selected: ReadonlySet<K>, visible: ReadonlySet<K>): Set<K> | null {
  const kept = new Set([...selected].filter((k) => visible.has(k)))
  return kept.size === selected.size ? null : kept
}

/**
 * Where a key moves the focus in a table whose rows form one tab stop (roving tabindex): Arrow Up/Down
 * by one row, Page Up/Down by a page, Home/End to the ends. ``null`` for any other key, or an empty table.
 */
export function rowNavIndex(key: string, current: number, count: number, page: number): number | null {
  if (count <= 0) return null
  const at = Math.min(Math.max(current, 0), count - 1)
  const step = Math.max(1, page)
  const next: Record<string, number> = { ArrowDown: at + 1, ArrowUp: at - 1, PageDown: at + step, PageUp: at - step, Home: 0, End: count - 1 }
  if (!(key in next)) return null
  return Math.min(Math.max(next[key], 0), count - 1)
}
