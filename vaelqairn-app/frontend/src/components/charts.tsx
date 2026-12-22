import type { ReactNode } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts'
import { asText, cn, fmtMs, fmtNum, fmtPct } from '../lib/utils'
import { SERIES } from '../lib/chartColors'

/*
 * Chart conventions (dataviz skill): thin marks, ≤24px bars with 4px rounded data-ends,
 * 2px lines, ≥8px markers with a surface ring, hairline solid grid, hover tooltips,
 * a legend for ≥2 series, text in ink tokens (never the series color), one y-axis.
 */

export const STATUS = {
  ok: 'var(--status-good)',
  rate_limited: 'var(--status-warning)',
  app_error: 'var(--status-serious)',
  error: 'var(--status-critical)',
}

const axisProps = {
  stroke: 'var(--axis)',
  tick: { fill: 'var(--axis-ink)', fontSize: 11 },
  tickLine: false,
} as const

function TooltipBox({ active, payload, label, labelFormat, valueFormat }: { active?: boolean; payload?: { name?: string; value?: unknown; color?: string; payload?: Record<string, unknown> }[]; label?: unknown; labelFormat?: (l: unknown, p?: Record<string, unknown>) => ReactNode; valueFormat?: (v: number, name?: string) => string }) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-lg">
      <div className="mb-1 font-medium">{labelFormat ? labelFormat(label, payload[0]?.payload) : asText(label)}</div>
      {payload.map((p, i) => (
        <div key={i} className="flex items-center gap-2 text-muted">
          <span className="inline-block size-2 rounded-full" style={{ background: p.color }} />
          <span>{p.name}</span>
          <span className="ml-auto pl-3 font-medium text-fg tabular">{typeof p.value === 'number' ? (valueFormat ? valueFormat(p.value, p.name) : fmtNum(p.value)) : String(p.value)}</span>
        </div>
      ))}
    </div>
  )
}

function Legend({ items }: { items: { label: string; color: string }[] }) {
  if (items.length < 2) return null
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
      {items.map((i) => (
        <span key={i.label} className="inline-flex items-center gap-1.5">
          <span className="inline-block size-2.5 rounded-sm" style={{ background: i.color }} />
          {i.label}
        </span>
      ))}
    </div>
  )
}

export function ChartCard({ title, subtitle, legend, children, className }: { title: string; subtitle?: string; legend?: { label: string; color: string }[]; children: ReactNode; className?: string }) {
  return (
    <figure className={cn('rounded-lg border border-line bg-surface p-4', className)}>
      <figcaption className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <div className="text-[13px] font-semibold">{title}</div>
          {subtitle && <div className="text-xs text-muted">{subtitle}</div>}
        </div>
        {legend && <Legend items={legend} />}
      </figcaption>
      {children}
    </figure>
  )
}

function binDigits(bins: { start: number; end: number }[]): number {
  const width = bins.length ? bins[0].end - bins[0].start : 1
  return width >= 1 || width <= 0 ? 0 : width >= 0.1 ? 1 : 2
}

export function HistogramChart({ bins, height = 200, unit = 'ms' }: { bins: { start: number; end: number; count: number }[]; height?: number; unit?: string }) {
  // Bins narrower than 1 need decimals, or neighbouring ticks read the same.
  const digits = binDigits(bins)
  const data = bins.map((b) => ({ ...b, label: `${fmtNum(b.start, digits)}–${fmtNum(b.end, digits)} ${unit}`, mid: (b.start + b.end) / 2 }))
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 4, right: 8, bottom: 0, left: -8 }} barCategoryGap={2}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey="mid" {...axisProps} tickFormatter={(v) => fmtNum(Number(v), digits)} minTickGap={24} />
        <YAxis {...axisProps} allowDecimals={false} width={40} axisLine={false} />
        <Tooltip cursor={{ fill: 'var(--surface-2)' }} content={<TooltipBox labelFormat={(_l, p) => asText(p?.label)} />} />
        <Bar dataKey="count" name="Requests" fill={SERIES[0]} radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  )
}

export function LinesChart({
  data,
  xKey,
  series,
  height = 220,
  xLabel,
  yFormat = (v) => fmtNum(v),
  xFormat = (v) => String(v),
}: {
  data: Record<string, unknown>[]
  xKey: string
  series: { key: string; label: string; color?: string }[]
  height?: number
  xLabel?: string
  yFormat?: (v: number) => string
  xFormat?: (v: unknown) => string
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 16, bottom: xLabel ? 14 : 0, left: 0 }}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey={xKey} {...axisProps} tickFormatter={xFormat} label={xLabel ? { value: xLabel, position: 'insideBottom', offset: -8, fill: 'var(--axis-ink)', fontSize: 11 } : undefined} />
        <YAxis {...axisProps} axisLine={false} width={56} tickFormatter={(v) => yFormat(Number(v))} />
        <Tooltip cursor={{ stroke: 'var(--axis)', strokeWidth: 1 }} content={<TooltipBox labelFormat={(l) => `${xLabel ?? xKey}: ${xFormat(l)}`} valueFormat={(v) => yFormat(v)} />} />
        {series.map((s, i) => (
          <Line
            key={s.key}
            dataKey={s.key}
            name={s.label}
            stroke={s.color ?? SERIES[i % SERIES.length]}
            strokeWidth={2}
            dot={{ r: 4, strokeWidth: 2, stroke: 'var(--surface)', fill: s.color ?? SERIES[i % SERIES.length] }}
            activeDot={{ r: 5, strokeWidth: 2, stroke: 'var(--surface)' }}
            isAnimationActive={false}
            connectNulls
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
  )
}

export function StackedStatusBars({ data, xKey, keys, height = 220, xLabel }: { data: Record<string, unknown>[]; xKey: string; keys: { key: string; label: string; color: string }[]; height?: number; xLabel?: string }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: xLabel ? 14 : 0, left: -8 }}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey={xKey} {...axisProps} label={xLabel ? { value: xLabel, position: 'insideBottom', offset: -8, fill: 'var(--axis-ink)', fontSize: 11 } : undefined} />
        <YAxis {...axisProps} axisLine={false} allowDecimals={false} width={40} />
        <Tooltip cursor={{ fill: 'var(--surface-2)' }} content={<TooltipBox labelFormat={(l) => `${xLabel ?? xKey}: ${String(l)}`} />} />
        {keys.map((k, i) => (
          <Bar key={k.key} dataKey={k.key} name={k.label} stackId="s" fill={k.color} stroke="var(--surface)" strokeWidth={2} maxBarSize={24} radius={i === keys.length - 1 ? [4, 4, 0, 0] : 0} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

export interface LengthPoint {
  length: number
  latency: number
  status: 'ok' | 'rejected' | 'inconclusive'
  label: string
}

export function LengthScatter({ points, height = 240 }: { points: LengthPoint[]; height?: number }) {
  const groups = [
    { key: 'ok', label: 'Accepted', color: STATUS.ok },
    { key: 'rejected', label: 'Rejected', color: STATUS.error },
    { key: 'inconclusive', label: 'Inconclusive', color: STATUS.rate_limited },
  ]
  return (
    <ResponsiveContainer width="100%" height={height}>
      <ScatterChart margin={{ top: 8, right: 16, bottom: 14, left: 0 }}>
        <CartesianGrid stroke="var(--grid)" />
        <XAxis type="number" dataKey="length" name="length" scale="log" domain={['auto', 'auto']} {...axisProps} tickFormatter={(v) => fmtNum(Number(v), 0)} label={{ value: 'Message Length (Characters, Log Scale)', position: 'insideBottom', offset: -8, fill: 'var(--axis-ink)', fontSize: 11 }} />
        <YAxis type="number" dataKey="latency" name="latency" {...axisProps} axisLine={false} width={56} tickFormatter={(v) => fmtMs(Number(v))} />
        <ZAxis range={[64, 64]} />
        <Tooltip
          cursor={{ stroke: 'var(--axis)' }}
          content={({ active, payload }) => {
            const p = payload?.[0]?.payload as { length: number; latency: number; label: string } | undefined
            if (!active || !p) return null
            return (
              <div className="rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs shadow-lg">
                <div className="font-medium">{fmtNum(p.length, 0)} characters</div>
                <div className="text-muted">{p.label}</div>
                <div className="text-muted">latency {fmtMs(p.latency)}</div>
              </div>
            )
          }}
        />
        {groups.map((g) => (
          // A log axis can't place 0 or negative lengths (they would break the whole chart).
          <Scatter key={g.key} name={g.label} data={points.filter((p) => p.status === g.key && p.length > 0 && Number.isFinite(p.latency))} fill={g.color} stroke="var(--surface)" strokeWidth={2} isAnimationActive={false} />
        ))}
      </ScatterChart>
    </ResponsiveContainer>
  )
}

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
