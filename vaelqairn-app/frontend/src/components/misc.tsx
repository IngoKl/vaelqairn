import { Download, Info, X } from 'lucide-react'
import { useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { api } from '../api/client'
import { useDownload, useRunTags } from '../api/hooks'
import { fmtPp } from '../lib/rateCompare'
import { filledColumns, numericColumns, preview } from '../lib/table'
import { asText, cn, fmtMs, fmtNum, fmtPct, humanize, isolate } from '../lib/utils'
import { Button, focusRing, Hint, Menu, MenuItem, MenuLabel, MenuSeparator, onActivateKey, Th } from './ui'

export function ExportMenu({ runId, hasTables, label = 'Export' }: { runId: string; hasTables?: boolean; label?: string }) {
  const download = useDownload()
  // An export of a large run is made and fetched whole before the browser saves it: show that it is on its
  // way, and start no second one meanwhile.
  const [busy, setBusy] = useState(false)
  const go = async (fmt: string) => {
    if (busy) return
    setBusy(true)
    try {
      await download(api.runs.exportUrl(runId, fmt), `run_${runId}.${fmt}`)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Menu
      trigger={
        <Button icon={<Download className="size-3.5" />} loading={busy} title={busy ? 'Preparing the export…' : undefined}>
          {label}
        </Button>
      }
    >
      <MenuLabel>Results</MenuLabel>
      <MenuItem onSelect={() => go('csv')}>CSV (Flat, One Row per Exchange)</MenuItem>
      <MenuItem onSelect={() => go('xlsx')}>Excel (XLSX, With Summary Tables)</MenuItem>
      <MenuItem onSelect={() => go('jsonl')}>JSONL (Full Fidelity, Raw Traffic)</MenuItem>
      <MenuItem onSelect={() => go('parquet')}>Parquet</MenuItem>
      <MenuItem onSelect={() => go('json')}>JSON Bundle (Run + Snapshots + Results)</MenuItem>
      <MenuSeparator />
      <MenuLabel>Analysis</MenuLabel>
      <MenuItem onSelect={() => go('summary')}>Summary (JSON)</MenuItem>
      <MenuItem disabled={!hasTables} onSelect={() => go('tables')}>
        {hasTables ? 'Summary Tables (CSV in ZIP)' : 'Summary Tables (None in This Run)'}
      </MenuItem>
    </Menu>
  )
}

/** Request-health metrics every run reports; summaries that show a module's own results leave them out. */
export const COMMON_METRICS: ReadonlySet<string> = new Set(['requests', 'ok', 'error_rate', 'latency_mean_ms', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms', 'tokens_out_total'])

/** Format a metric by its key name. */
export function fmtMetric(key: string, v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'object') return JSON.stringify(v)
  if (typeof v !== 'number') return asText(v)
  if (/_ms$|_ms_|latency|ttft/.test(key)) return fmtMs(v)
  // Uplifts and gaps are differences of two rates: percentage points, signed.
  if (/uplift|_gap$/.test(key) && v <= 1 && v >= -1) return fmtPp(v)
  // asr_at_<n>(_turns): attack success rate within the first n attempts or turns (the attacker modules).
  if (/(_rate$|^rate$|_rate_|^asr_at_|error_rate|modal_share|_share$|score|jaccard|levenshtein|semantic|length_cv|accuracy|_every_time$)/.test(key) && !key.startsWith('ramp_') && !key.startsWith('unscored') && v <= 1 && v >= -1) return fmtPct(v)
  return fmtNum(v)
}

export function MetricGrid({ metrics, labels = {}, hint = {}, keysOrder, className }: { metrics: Record<string, unknown>; labels?: Record<string, string>; hint?: Record<string, string>; keysOrder?: string[]; className?: string }) {
  const entries = (keysOrder ? keysOrder.filter((k) => k in metrics).map((k) => [k, metrics[k]] as const) : Object.entries(metrics)).filter(([, v]) => v !== undefined)
  return (
    <div className={cn('grid grid-cols-2 content-start gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6', className)}>
      {entries.map(([k, v]) => (
        <div key={k} className="rounded-lg border border-line bg-surface px-3.5 py-3">
          <div className="flex items-start gap-1 text-[11.5px] leading-snug text-muted">
            {/* Two lines before it clips: one line cuts "Baseline Success Rate" to "Baseline Success R…" in a narrow card. */}
            <span className="line-clamp-2 break-words" title={labels[k] ?? humanize(k)}>
              {labels[k] ?? humanize(k)}
            </span>
            {hint[k] && (
              <Hint content={hint[k]} className="mt-0.5 shrink-0 text-faint hover:text-fg">
                <Info className="size-3" aria-label={`About ${labels[k] ?? humanize(k)}`} />
              </Hint>
            )}
          </div>
          {typeof v === 'string' ? (
            // Only a plain first word is capitalised: an identifier ("send_email") keeps its spelling.
            <div className={cn('mt-1 line-clamp-4 text-[13px] leading-snug font-semibold break-words', /^[a-z]+(\s|$)/.test(v) && 'first-letter:uppercase')} title={preview(v, 2000)}>
              {preview(v, 500)}
            </div>
          ) : (
            <div className="mt-0.5 truncate text-lg font-semibold tracking-tight">{fmtMetric(k, v)}</div>
          )}
        </div>
      ))}
    </div>
  )
}

/** Tag chips with an input; ``suggestions`` are offered while typing (default: the tags runs already use). */
export function TagEditor({ tags, onChange, placeholder = 'Add tag…', suggestions }: { tags: string[]; onChange: (t: string[]) => void; placeholder?: string; suggestions?: string[] }) {
  const [text, setText] = useState('')
  const { data: runTags = [] } = useRunTags()
  const known = (suggestions ?? runTags).filter((t) => !tags.includes(t))
  // One list per editor: two editors on a page must not share (or clash on) the id.
  const listId = useId()
  const add = (t: string) => {
    const v = t.trim()
    if (v && !tags.includes(v)) onChange([...tags, v])
    setText('')
  }
  return (
    <div className="flex min-h-8 flex-wrap items-center gap-1 rounded-md border border-line bg-surface px-1.5 py-1 focus-within:border-accent">
      {tags.map((t) => (
        <span key={t} className="inline-flex h-5 items-center gap-0.5 rounded bg-accent-soft pr-0.5 pl-1.5 text-[11.5px] font-medium text-accent">
          {t}
          <button type="button" onClick={() => onChange(tags.filter((x) => x !== t))} className="rounded p-0.5 hover:bg-accent/15" aria-label={`Remove ${isolate(t)}`}>
            <X className="size-3" />
          </button>
        </span>
      ))}
      <input
        name="tag"
        list={listId}
        className="h-6 min-w-24 flex-1 bg-transparent px-1 text-[13px] outline-none placeholder:text-faint"
        placeholder={placeholder}
        aria-label="Add a tag (Enter or comma to add)"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ',') {
            e.preventDefault()
            add(text)
          } else if (e.key === 'Backspace' && !text && tags.length) onChange(tags.slice(0, -1))
        }}
        onBlur={() => text && add(text)}
      />
      <datalist id={listId}>
        {known.map((t) => (
          <option key={t} value={t} />
        ))}
      </datalist>
    </div>
  )
}

export function SimpleTable({ rows, columns, className, maxHeight = 420, onRowClick, render }: { rows: Record<string, unknown>[]; columns?: string[]; className?: string; maxHeight?: number; onRowClick?: (row: Record<string, unknown>, i: number) => void; render?: Record<string, (v: unknown, row: Record<string, unknown>) => ReactNode> }) {
  const cols = filledColumns(rows, columns ?? Array.from(new Set(rows.flatMap((r) => Object.keys(r)))), render)
  // A table that scrolls must be reachable to be scrolled by keyboard; one that doesn't is no tab stop.
  const box = useRef<HTMLDivElement>(null)
  const [scrolls, setScrolls] = useState(false)
  useLayoutEffect(() => {
    const el = box.current
    if (el) setScrolls(el.scrollHeight > el.clientHeight + 1 || el.scrollWidth > el.clientWidth + 1)
  }, [rows, columns, maxHeight])
  if (!rows.length) return <p className="text-[13px] text-muted">No rows.</p>
  const numeric = numericColumns(rows, cols)
  return (
    <div
      ref={box}
      tabIndex={scrolls ? 0 : undefined}
      role={scrolls ? 'group' : undefined}
      aria-label={scrolls ? 'Table' : undefined}
      className={cn('overflow-auto rounded-lg border border-line', focusRing, className)}
      style={{ maxHeight }}
    >
      <table className="w-full border-collapse text-[12.5px]">
        <thead className="sticky top-0 bg-surface-2">
          <tr>
            {cols.map((c) => (
              <Th key={c} align={numeric.has(c) ? 'right' : 'left'} className="border-b border-line px-2.5 py-1.5">
                {humanize(c)}
              </Th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr
              key={i}
              onClick={() => onRowClick?.(r, i)}
              tabIndex={onRowClick ? 0 : undefined}
              onKeyDown={onRowClick ? onActivateKey(() => onRowClick(r, i)) : undefined}
              className={cn('border-b border-line last:border-0', onRowClick && cn('cursor-pointer hover:bg-surface-2', focusRing))}
            >
              {cols.map((c) => {
                const v = r[c]
                return (
                  <td key={c} className={cn('max-w-[420px] truncate px-2.5 py-1.5', numeric.has(c) && 'text-right tabular')} title={typeof v === 'string' ? preview(v, 2000) : undefined}>
                    {render?.[c] ? render[c](v, r) : typeof v === 'string' ? preview(v, 500) : typeof v === 'object' && v !== null ? preview(JSON.stringify(v), 500) : fmtMetric(c, v)}
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
