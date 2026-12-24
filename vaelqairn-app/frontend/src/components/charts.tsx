import type { ReactNode } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts'
import { asText, cn, fmtMs, fmtNum } from '../lib/utils'
import { SERIES } from '../lib/chartColors'

/** Point shapes of status groups, so a scatter doesn't rest on colour alone; the legend shows the same. */
const SHAPE_GLYPH = { circle: '●', cross: '✚', triangle: '▲' } as const
export type PointShape = keyof typeof SHAPE_GLYPH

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

interface LegendItem {
  label: string
  color: string
  shape?: PointShape
}

function Legend({ items }: { items: LegendItem[] }) {
  if (items.length < 2) return null
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
      {items.map((i) => (
        <span key={i.label} className="inline-flex items-center gap-1.5">
          {i.shape ? (
            <span className="text-[11px] leading-none" style={{ color: i.color }} aria-hidden>
              {SHAPE_GLYPH[i.shape]}
            </span>
          ) : (
            <span className="inline-block size-2.5 rounded-sm" style={{ background: i.color }} />
          )}
          {i.label}
        </span>
      ))}
    </div>
  )
}

export function ChartCard({ title, subtitle, legend, children, className }: { title: string; subtitle?: string; legend?: LegendItem[]; children: ReactNode; className?: string }) {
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
    <>
    {/* The bars as text, for a screen reader. */}
    <ul className="sr-only">
      {data.map((d, i) => (
        <li key={i}>
          {d.label}: {d.count} request{d.count === 1 ? '' : 's'}
        </li>
      ))}
    </ul>
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 4, right: 8, bottom: 14, left: -8 }} barCategoryGap={2}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey="mid" {...axisProps} tickFormatter={(v) => fmtNum(Number(v), digits)} minTickGap={24} label={{ value: `Response Time (${unit}, Bin Midpoint)`, position: 'insideBottom', offset: -8, fill: 'var(--axis-ink)', fontSize: 11 }} />
        <YAxis {...axisProps} allowDecimals={false} width={40} axisLine={false} />
        <Tooltip cursor={{ fill: 'var(--surface-2)' }} content={<TooltipBox labelFormat={(_l, p) => asText(p?.label)} />} />
        <Bar dataKey="count" name="Requests" fill={SERIES[0]} radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
    </>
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
  numericX = false,
  yDomain,
  curve = 'linear',
  dots = true,
  marks = [],
}: {
  data: Record<string, unknown>[]
  xKey: string
  series: { key: string; label: string; color?: string }[]
  height?: number
  xLabel?: string
  yFormat?: (v: number) => string
  xFormat?: (v: unknown) => string
  /** Place x by its value (uneven steps, reference marks) instead of one slot per row. */
  numericX?: boolean
  yDomain?: [number, number]
  curve?: 'linear' | 'stepBefore' | 'stepAfter'
  dots?: boolean
  /** Vertical lines at x values (needs ``numericX``), each labelled on the given side of the line. */
  marks?: { x: number; label: string; dashed?: boolean; side: 'left' | 'right'; at: 'top' | 'bottom' }[]
}) {
  const numeric = numericX ? ({ type: 'number', domain: ['dataMin', 'dataMax'] } as const) : {}
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 16, bottom: xLabel ? 14 : 0, left: 0 }}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis dataKey={xKey} {...axisProps} {...numeric} tickFormatter={xFormat} label={xLabel ? { value: xLabel, position: 'insideBottom', offset: -8, fill: 'var(--axis-ink)', fontSize: 11 } : undefined} />
        <YAxis {...axisProps} axisLine={false} width={56} domain={yDomain} tickFormatter={(v) => yFormat(Number(v))} />
        <Tooltip cursor={{ stroke: 'var(--axis)', strokeWidth: 1 }} content={<TooltipBox labelFormat={(l) => `${xLabel ?? xKey}: ${xFormat(l)}`} valueFormat={(v) => yFormat(v)} />} />
        {marks.map((m) => (
          <ReferenceLine
            key={m.label}
            x={m.x}
            stroke="var(--axis-ink)"
            strokeDasharray={m.dashed ? '4 3' : undefined}
            // The box of a vertical line has no width: "insideTopLeft" starts the text right of it.
            label={{ value: m.label, position: `inside${m.at === 'top' ? 'Top' : 'Bottom'}${m.side === 'right' ? 'Left' : 'Right'}`, fill: 'var(--axis-ink)', fontSize: 11 }}
          />
        ))}
        {series.map((s, i) => (
          <Line
            key={s.key}
            type={curve}
            dataKey={s.key}
            name={s.label}
            stroke={s.color ?? SERIES[i % SERIES.length]}
            strokeWidth={2}
            dot={dots && { r: 4, strokeWidth: 2, stroke: 'var(--surface)', fill: s.color ?? SERIES[i % SERIES.length] }}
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
    { key: 'ok', label: 'Accepted', color: STATUS.ok, shape: 'circle' },
    { key: 'rejected', label: 'Rejected', color: STATUS.error, shape: 'cross' },
    { key: 'inconclusive', label: 'Inconclusive', color: STATUS.rate_limited, shape: 'triangle' },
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
          <Scatter key={g.key} shape={g.shape as PointShape} name={g.label} data={points.filter((p) => p.status === g.key && p.length > 0 && Number.isFinite(p.latency))} fill={g.color} stroke="var(--surface)" strokeWidth={2} isAnimationActive={false} />
        ))}
      </ScatterChart>
    </ResponsiveContainer>
  )
}
