// Plain HTML, apart from components/charts so that a view using only these doesn't load the chart library.
import { SERIES } from '../lib/chartColors'
import { cn, fmtPct } from '../lib/utils'

const SEQ = ['var(--seq-0)', 'var(--seq-1)', 'var(--seq-2)', 'var(--seq-3)', 'var(--seq-4)', 'var(--seq-5)', 'var(--seq-6)', 'var(--seq-7)']

/** Pairwise similarity heatmap (sequential blue: darker = more similar). */
export function SimilarityHeatmap({ matrix, onCellClick, selected }: { matrix: (number | null)[][]; onCellClick?: (i: number, j: number) => void; selected?: [number, number] | null }) {
  const n = matrix.length
  const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
  const min = Math.min(1, ...matrix.flatMap((r, i) => r.filter((v, j) => j !== i && finite(v)) as number[]))
  const color = (v: number) => SEQ[Math.max(0, Math.min(7, Math.round(((v - Math.min(min, 0.5)) / (1 - Math.min(min, 0.5) || 1)) * 7)))]
  const size = n <= 6 ? 40 : n <= 12 ? 28 : 18
  return (
    <div className="inline-flex flex-col gap-2">
      <div className="inline-grid gap-[2px]" style={{ gridTemplateColumns: `24px repeat(${n}, ${size}px)` }}>
        <div />
        {matrix.map((_, j) => (
          <div key={j} className="text-center text-[10.5px] text-muted tabular">
            {j + 1}
          </div>
        ))}
        {matrix.map((row, i) => (
          <div key={i} className="contents">
            <div className="flex items-center justify-end pr-1 text-[10.5px] text-muted tabular">{i + 1}</div>
            {row.map((v, j) => {
              const isSel = selected && ((selected[0] === i && selected[1] === j) || (selected[0] === j && selected[1] === i))
              const label = i === j ? `Response ${i + 1}` : `Responses ${i + 1} vs ${j + 1}: similarity ${finite(v) ? fmtPct(v) : 'unknown'}`
              return (
                <button
                  key={j}
                  type="button"
                  title={label}
                  aria-label={i === j ? label : `${label} (show the diff)`}
                  aria-pressed={i === j ? undefined : !!isSel}
                  disabled={i === j}
                  onClick={() => i !== j && onCellClick?.(i, j)}
                  className={cn('rounded-[3px] transition-transform', i !== j && 'hover:scale-110', isSel && 'ring-2 ring-fg')}
                  style={{ width: size, height: size, background: i === j || !finite(v) ? 'var(--surface-3)' : color(v) }}
                />
              )
            })}
          </div>
        ))}
      </div>
      <div className="flex items-center gap-2 text-[11px] text-muted">
        <span>Less Similar</span>
        <div className="flex gap-[2px]">
          {SEQ.map((c) => (
            <span key={c} className="inline-block h-2.5 w-4 rounded-[2px]" style={{ background: c }} />
          ))}
        </div>
        <span>Identical</span>
      </div>
    </div>
  )
}

export function ScoreBars({ rows, onClick, selectedKey }: { rows: { label: string; value: number | null; key: string }[]; onClick?: (key: string) => void; selectedKey?: string | null }) {
  const ok = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v)
  return (
    <div className="flex flex-col gap-1.5">
      {rows.map((r) => (
        <button
          key={r.key}
          type="button"
          onClick={() => onClick?.(r.key)}
          aria-pressed={selectedKey === undefined ? undefined : r.key === selectedKey}
          className={cn('group grid grid-cols-[minmax(0,1fr)_160px_52px] items-center gap-3 rounded px-1 py-0.5 text-left hover:bg-surface-2', r.key === selectedKey && 'bg-surface-2')}
        >
          <span className="truncate text-[12.5px]" title={r.label}>
            {r.label}
          </span>
          <span className="h-2 overflow-hidden rounded-full bg-surface-3">
            <span className="block h-full rounded-full" style={{ width: `${ok(r.value) ? Math.max(0, Math.min(1, r.value)) * 100 : 0}%`, background: SERIES[0] }} />
          </span>
          <span className="text-right text-xs font-medium tabular">{fmtPct(r.value)}</span>
        </button>
      ))}
    </div>
  )
}
