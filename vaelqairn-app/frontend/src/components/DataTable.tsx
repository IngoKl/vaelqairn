import { useVirtualizer } from '@tanstack/react-virtual'
import { ArrowDown, ArrowUp, Columns3, ListFilter, Search } from 'lucide-react'
import { useEffect, useEffectEvent, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { matchFilter, rowNavIndex, sortRows, visibleSelection, type TableQuery } from '../lib/table'
import { STORAGE_KEYS } from '../lib/storageKeys'
import { asText, cn, fmtInt } from '../lib/utils'
import { Button, Checkbox, focusRing, Input, Menu, MenuCheckbox, MenuLabel, onActivateKey } from './ui'

export interface Column<T> {
  id: string
  header: string
  value: (row: T) => unknown
  cell?: (row: T) => ReactNode
  width?: number
  grow?: boolean
  align?: 'left' | 'right'
  hidden?: boolean
  sortable?: boolean
  filterable?: boolean
  title?: string
}

interface Props<T> {
  rows: T[]
  columns: Column<T>[]
  rowKey: (row: T) => string | number
  onRowClick?: (row: T, index: number, visibleRows: T[]) => void
  height?: string
  toolbar?: ReactNode
  storageKey?: string
  selectable?: boolean
  selected?: Set<string | number>
  onSelectedChange?: (s: Set<string | number>) => void
  rowClassName?: (row: T) => string | undefined
  /** Shown when there are no rows at all. */
  emptyMessage?: ReactNode
  rowHeight?: number
  initialSort?: { id: string; dir: 'asc' | 'desc' }
  /** Hide the built-in search box (e.g. when the page has its own search). */
  hideSearch?: boolean
  /** Placeholder (and accessible name) of the built-in search box, e.g. "Search results…". */
  searchPlaceholder?: string
  /** Accessible name of the table, e.g. "Runs". */
  ariaLabel?: string
  /**
   * Keep selected rows that a search or column filter hides. By default they are unselected, so bulk
   * actions never reach rows out of view; a picker whose selection is the value (Compare) keeps them.
   */
  keepHiddenSelection?: boolean
  /** Search and column filters to start with, and a listener for changes (a page keeping them in its URL). */
  initialQuery?: TableQuery
  onQueryChange?: (q: TableQuery) => void
}

/** The user's column choices (``true`` = hidden); columns without one use their ``hidden`` default. */
type ColumnChoices = Record<string, boolean>

function loadChoices(key: string | undefined): ColumnChoices {
  if (!key) return {}
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.columns(key))
    const saved = raw ? (JSON.parse(raw) as unknown) : null
    return saved && typeof saved === 'object' && !Array.isArray(saved) ? (saved as ColumnChoices) : {}
  } catch {
    return {} // storage unavailable or corrupt
  }
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  onRowClick,
  height = 'calc(100vh - 300px)',
  toolbar,
  storageKey,
  selectable,
  selected,
  onSelectedChange,
  rowClassName,
  emptyMessage,
  rowHeight = 34,
  initialSort,
  hideSearch,
  searchPlaceholder = 'Search…',
  ariaLabel,
  keepHiddenSelection,
  initialQuery,
  onQueryChange,
}: Props<T>) {
  const [sort, setSort] = useState<{ id: string; dir: 'asc' | 'desc' } | null>(initialSort ?? null)
  const [search, setSearch] = useState(initialQuery?.search ?? '')
  const [filters, setFilters] = useState<Record<string, string>>(initialQuery?.filters ?? {})
  // Filters that came with the page are shown: an unexplained short table would read as missing rows.
  const [showFilters, setShowFilters] = useState(() => Object.keys(initialQuery?.filters ?? {}).length > 0)
  // Choices are kept per column id, so columns that appear later (e.g. while results stream in) still
  // get their own default, and a different ``storageKey`` loads its own choices.
  const [choices, setChoices] = useState<{ key: string | undefined; value: ColumnChoices }>(() => ({ key: storageKey, value: loadChoices(storageKey) }))
  if (choices.key !== storageKey) setChoices({ key: storageKey, value: loadChoices(storageKey) })
  const hidden = useMemo(
    () => new Set(columns.filter((c) => (Object.prototype.hasOwnProperty.call(choices.value, c.id) ? choices.value[c.id] : !!c.hidden)).map((c) => c.id)),
    [columns, choices],
  )
  const parentRef = useRef<HTMLDivElement>(null)

  const visibleCols = columns.filter((c) => !hidden.has(c.id))

  const view = useMemo(() => {
    const q = search.trim().toLowerCase()
    const searchCols = columns.filter((c) => !hidden.has(c.id))
    const active = Object.entries(filters)
      .filter(([, f]) => f.trim())
      .map(([id, f]) => [columns.find((c) => c.id === id), f] as const)
      .filter((x): x is readonly [Column<T>, string] => !!x[0])
    const out = rows.filter((r) => {
      if (q && !searchCols.some((c) => asText(c.value(r)).toLowerCase().includes(q))) return false
      for (const [col, f] of active) if (!matchFilter(col.value(r), f)) return false
      return true
    })
    const col = sort && columns.find((c) => c.id === sort.id)
    return sort && col ? sortRows(out, col.value, sort.dir) : out
  }, [rows, search, filters, sort, columns, hidden])

  // A new search or column filter unselects the rows it hides (see ``keepHiddenSelection``).
  const pruneSelection = useEffectEvent(() => {
    if (!selectable || keepHiddenSelection || !selected?.size) return
    const kept = visibleSelection(selected, new Set(view.map(rowKey)))
    if (kept) onSelectedChange?.(kept)
  })
  useEffect(() => pruneSelection(), [search, filters])

  const report = useEffectEvent(() => onQueryChange?.({ search, filters }))
  const reported = useRef({ search, filters })
  useEffect(() => {
    if (reported.current.search === search && reported.current.filters === filters) return
    reported.current = { search, filters }
    report()
  }, [search, filters])

  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual is not React Compiler-safe; the app doesn't use the compiler
  const virtualizer = useVirtualizer({
    count: view.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => rowHeight,
    overscan: 16,
  })

  // The rows are one tab stop (roving tabindex): Tab moves past the table, the arrow keys, Page Up/Down,
  // Home and End move between rows. Otherwise every row would be a tab stop, and a keyboard user
  // would tab through hundreds of results to reach what follows the table.
  const [focusRow, setFocusRow] = useState(0)
  const pendingFocus = useRef<number | null>(null)
  const rendered = virtualizer.getVirtualItems()
  const wanted = Math.min(focusRow, Math.max(0, view.length - 1))
  // When the row with the tab stop has scrolled out of the rendered window, the first rendered row takes it.
  const tabStop = rendered.some((v) => v.index === wanted) ? wanted : (rendered[0]?.index ?? 0)
  const rowTarget = (i: number) => {
    const el = parentRef.current?.querySelector<HTMLElement>(`[data-row-index="${i}"]`)
    return onRowClick ? el : el?.querySelector<HTMLElement>('input')
  }
  useEffect(() => {
    if (pendingFocus.current === null) return
    const el = rowTarget(pendingFocus.current)
    if (el) {
      pendingFocus.current = null
      el.focus()
    }
  })
  const onRowKey = (e: KeyboardEvent<HTMLElement>, index: number) => {
    // Keys typed into a field inside a cell stay there.
    if (e.target instanceof Element && e.target.closest('textarea, select, [contenteditable], input:not([type=checkbox])')) return
    const page = Math.max(1, Math.floor((parentRef.current?.clientHeight ?? rowHeight * 10) / rowHeight) - 1)
    const next = rowNavIndex(e.key, index, view.length, page)
    if (next === null || e.altKey || e.ctrlKey || e.metaKey) return
    e.preventDefault()
    setFocusRow(next)
    pendingFocus.current = next
    virtualizer.scrollToIndex(next)
    const el = rowTarget(next)
    if (el) {
      pendingFocus.current = null
      el.focus()
    }
  }

  const template = [selectable ? '36px' : null, ...visibleCols.map((c) => (c.grow ? `minmax(${c.width ?? 260}px, 1fr)` : `${c.width ?? 130}px`))].filter(Boolean).join(' ')
  const minWidth = (selectable ? 36 : 0) + visibleCols.reduce((s, c) => s + (c.width ?? (c.grow ? 260 : 130)), 0)

  const toggleHidden = (id: string, show: boolean) => {
    setChoices((prev) => ({ ...prev, value: { ...prev.value, [id]: !show } }))
    if (storageKey) {
      try {
        // Merge into what is stored: other tables with this key may have columns this one lacks.
        localStorage.setItem(STORAGE_KEYS.columns(storageKey), JSON.stringify({ ...loadChoices(storageKey), [id]: !show }))
      } catch {
        /* storage unavailable */
      }
    }
  }

  const allSelected = selectable && view.length > 0 && view.every((r) => selected?.has(rowKey(r)))
  const activeFilters = Object.values(filters).filter((f) => f.trim()).length
  const narrowed = !!search.trim() || activeFilters > 0
  const count = (n: number) => `${fmtInt(n)} row${n === 1 ? '' : 's'}`
  // The header, plus the filter row when it is shown (for aria-rowindex of the virtual rows).
  const headerRows = showFilters ? 2 : 1
  // A row's name for its checkbox ("Select <run name>"): its first visible column's text.
  const rowName = (row: T) => (visibleCols[0] ? asText(visibleCols[0].value(row)) : '') || 'row'

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        {!hideSearch && (
          <div className="relative w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
            <Input className="pl-8" placeholder={searchPlaceholder} aria-label={searchPlaceholder === 'Search…' ? 'Search rows' : searchPlaceholder.replace(/…$/, '')} value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
        )}
        <Button size="md" variant={showFilters || activeFilters ? 'subtle' : 'secondary'} icon={<ListFilter className="size-3.5" />} onClick={() => setShowFilters(!showFilters)}>
          Filters{activeFilters ? ` (${activeFilters})` : ''}
        </Button>
        <Menu
          trigger={
            <Button icon={<Columns3 className="size-3.5" />}>
              Columns
            </Button>
          }
        >
          <MenuLabel>Visible Columns</MenuLabel>
          {columns.map((c) => (
            <MenuCheckbox key={c.id} checked={!hidden.has(c.id)} onChange={(v) => toggleHidden(c.id, v)}>
              {c.header}
            </MenuCheckbox>
          ))}
        </Menu>
        {toolbar}
        <span className="ml-auto text-xs text-muted tabular">
          {view.length === rows.length ? count(rows.length) : `${fmtInt(view.length)} of ${count(rows.length)}`}
        </span>
      </div>

      <div ref={parentRef} className="overflow-auto rounded-lg border border-line bg-surface" style={{ height }}>
        {/* Table semantics for assistive technology: the rows are virtualized divs in a CSS grid. */}
        <div style={{ minWidth }} className="relative" role="table" aria-label={ariaLabel} aria-rowcount={view.length + headerRows}>
          <div className="sticky top-0 z-10 border-b border-line bg-surface-2" role="rowgroup">
            <div className="grid" style={{ gridTemplateColumns: template }} role="row" aria-rowindex={1}>
              {selectable && (
                <div className="flex items-center justify-center" role="columnheader">
                  <Checkbox
                    ariaLabel="Select all rows"
                    checked={!!allSelected}
                    onChange={(v) => {
                      const next = new Set(selected)
                      for (const r of view) {
                        if (v) next.add(rowKey(r))
                        else next.delete(rowKey(r))
                      }
                      onSelectedChange?.(next)
                    }}
                  />
                </div>
              )}
              {visibleCols.map((c) => {
                const sortable = c.sortable !== false
                const active = sort?.id === c.id
                return (
                  <div key={c.id} role="columnheader" className="min-w-0" aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : sortable ? 'none' : undefined}>
                  <button
                    type="button"
                    title={c.title ?? c.header}
                    disabled={!sortable}
                    onClick={() => setSort(active ? (sort.dir === 'asc' ? { id: c.id, dir: 'desc' } : null) : { id: c.id, dir: 'asc' })}
                    className={cn(
                      'flex h-8 items-center gap-1 truncate px-2.5 text-left text-[11.5px] font-semibold tracking-wide text-muted uppercase',
                      c.align === 'right' && 'justify-end',
                      'w-full',
                      sortable && 'hover:text-fg',
                    )}
                  >
                    {/* Variable names ({{animal}}) are case-sensitive identifiers: never uppercase them. */}
                    <span className={cn('truncate', c.header.startsWith('{{') && 'font-mono normal-case tracking-normal')}>{c.header}</span>
                    {active && (sort.dir === 'asc' ? <ArrowUp className="size-3 shrink-0" /> : <ArrowDown className="size-3 shrink-0" />)}
                  </button>
                  </div>
                )
              })}
            </div>
            {showFilters && (
              <div className="grid border-t border-line" style={{ gridTemplateColumns: template }} role="row" aria-rowindex={2}>
                {selectable && <div role="cell" />}
                {visibleCols.map((c) => (
                  <div key={c.id} className="p-1" role="cell">
                    {c.filterable !== false && (
                      <input
                        name={`filter-${c.id}`}
                        className="h-6 w-full rounded border border-line bg-surface px-1.5 text-xs focus:border-accent focus:outline-none"
                        placeholder={c.align === 'right' ? '>100' : 'filter'}
                        title={c.align === 'right' ? 'Compare numbers (>100, <=0.5, =200, !=0) or type text to match' : 'Text to match; start with ! to exclude'}
                        aria-label={`Filter ${c.header}`}
                        value={filters[c.id] ?? ''}
                        onChange={(e) => setFilters({ ...filters, [c.id]: e.target.value })}
                      />
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {view.length === 0 ? (
            <div className="flex flex-col items-center gap-2 p-8 text-center text-[13px] text-muted">
              {rows.length > 0 && narrowed ? (
                <>
                  <span>No rows match the search or filters.</span>
                  <Button
                    size="sm"
                    onClick={() => {
                      setSearch('')
                      setFilters({})
                    }}
                  >
                    Clear Search and Filters
                  </Button>
                </>
              ) : (
                (emptyMessage ?? 'Nothing to show yet.')
              )}
            </div>
          ) : (
            <div style={{ height: virtualizer.getTotalSize(), position: 'relative' }} role="rowgroup">
              {virtualizer.getVirtualItems().map((vi) => {
                const row = view[vi.index]
                const key = rowKey(row)
                return (
                  <div
                    key={key}
                    data-row-key={String(key)}
                    data-row-index={vi.index}
                    role="row"
                    aria-rowindex={vi.index + headerRows + 1}
                    aria-selected={selectable ? !!selected?.has(key) : undefined}
                    onClick={() => onRowClick?.(row, vi.index, view)}
                    tabIndex={onRowClick ? (vi.index === tabStop ? 0 : -1) : undefined}
                    onFocus={() => setFocusRow(vi.index)}
                    onKeyDown={(e) => {
                      onRowKey(e, vi.index)
                      if (onRowClick && !e.defaultPrevented) onActivateKey(() => onRowClick(row, vi.index, view))(e)
                    }}
                    className={cn(
                      'absolute left-0 grid w-full items-center border-b border-line text-[13px]',
                      onRowClick && cn('cursor-pointer hover:bg-surface-2', focusRing),
                      selected?.has(key) && 'bg-accent-soft/60',
                      rowClassName?.(row),
                    )}
                    style={{ top: 0, transform: `translateY(${vi.start}px)`, height: rowHeight, gridTemplateColumns: template }}
                  >
                    {selectable && (
                      // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions -- only stops a click on the checkbox from also opening the row; keys go to the checkbox
                      <div className="flex items-center justify-center" role="cell" onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          ariaLabel={`Select ${rowName(row)}`}
                          // Only the tab-stop row's checkbox is in the tab order (after the row itself).
                          tabIndex={vi.index === tabStop ? 0 : -1}
                          checked={!!selected?.has(key)}
                          onChange={(v) => {
                            const next = new Set(selected)
                            if (v) next.add(key)
                            else next.delete(key)
                            onSelectedChange?.(next)
                          }}
                        />
                      </div>
                    )}
                    {visibleCols.map((c) => {
                      const content = c.cell ? c.cell(row) : asText(c.value(row))
                      return (
                        <div key={c.id} role="cell" className={cn('min-w-0 truncate px-2.5', c.align === 'right' && 'text-right tabular')} title={typeof content === 'string' ? content : undefined}>
                          {content}
                        </div>
                      )
                    })}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>
      {rendered.length < view.length && (
        // The rows are virtualized: paper gets only those on screen.
        <p className="hidden text-xs print:block">
          Only some of the {fmtInt(view.length)} rows are printed here. Print the project report, or export the data, for all of them.
        </p>
      )}
    </div>
  )
}
