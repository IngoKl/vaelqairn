import { ChartCard, LengthScatter, STATUS, StackedStatusBars, type LengthPoint } from '../components/charts'
import { MetricGrid, SimpleTable } from '../components/misc'
import { KV } from '../components/resultDrawer'
import { OutcomeBadge } from '../components/status'
import { Badge, Card } from '../components/ui'
import { display, headline, fmtInt } from '../lib/utils'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

const STACK_KEYS = [
  { key: 'ok', label: 'OK', color: STATUS.ok },
  { key: 'rate_limited', label: 'Rate Limited (429)', color: STATUS.rate_limited },
  { key: 'errors', label: 'Other Errors', color: STATUS.error },
]

export function LimitsSummary({ run, results }: ModuleViewProps) {
  const s = run.summary
  const t = s.tables ?? {}
  const headers = (s.rate_limit_headers ?? {}) as Record<string, string>
  // The ramp's unit (second or minute), so the tile says what its number counts.
  const rampUnit = t.ramp?.[0]?.unit === 'minute' ? 'Minute' : t.ramp?.[0]?.unit === 'second' ? 'Second' : null
  const lengthPoints = results
    .filter((r) => r.extra?.sub_test === 'length' || r.extra?.sub_test === 'length_search')
    .map((r): LengthPoint => ({
      length: Math.max(1, Number(r.extra.input_length ?? 1)),
      latency: r.latency_ms ?? 0,
      status: r.extra.accepted === true ? 'ok' : r.extra.accepted === false ? 'rejected' : 'inconclusive',
      label: r.outcome === 'ok' ? 'accepted' : `${r.error_code ?? r.outcome}${r.http_status ? ` (HTTP ${r.http_status})` : ''}`,
    }))
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {s.metrics && (
        <MetricGrid
          // Only what was measured (runs stored before the backend left the rest out).
          metrics={Object.fromEntries(Object.entries(s.metrics).filter(([, v]) => v !== null))}
          keysOrder={['max_accepted_length', 'min_rejected_length', 'needle_found_max_length', 'needle_missed_min_length', 'boundary_error_code', 'boundary_error', 'boundary_http_status', 'edge_failures', 'first_429_after', 'reported_limit', 'retry_after_s', 'recovered', 'burst_max_clean_level', 'ramp_max_clean_rate', 'requests']}
          labels={{
            max_accepted_length: 'Max Accepted Length (Chars)',
            min_rejected_length: 'Min Rejected Length (Chars)',
            needle_found_max_length: 'Longest Input With Needle Found (Chars)',
            needle_missed_min_length: 'Shortest Input With Needle Missed (Chars)',
            boundary_error_code: 'Error Code at the Boundary',
            boundary_error: 'Error Message at the Boundary',
            boundary_http_status: 'HTTP at the Boundary',
            edge_failures: 'Edge Inputs Failing',
            first_429_after: 'Accepted Before First 429',
            reported_limit: 'Reported Limit (Header)',
            retry_after_s: 'Retry-After (s)',
            recovered: 'Recovered After Waiting',
            burst_max_clean_level: 'Largest Clean Burst',
            ramp_max_clean_rate: rampUnit ? `Highest Clean Rate (Requests per ${rampUnit})` : 'Highest Clean Rate',
          }}
        />
      )}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />

      {(t.length?.length ?? 0) > 0 && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
          <ChartCard
            title="Message Length"
            subtitle="Each probe; rate-limited probes are retried and never counted as rejections"
            legend={[
              { label: 'Accepted', color: STATUS.ok, shape: 'circle' },
              { label: 'Rejected', color: STATUS.error, shape: 'cross' },
              ...(lengthPoints.some((p) => p.status === 'inconclusive') ? [{ label: 'Inconclusive', color: STATUS.rate_limited, shape: 'triangle' as const }] : []),
            ]}
          >
            <LengthScatter points={lengthPoints} />
          </ChartCard>
          <Card title="Length Probes" bodyClassName="p-0">
            <SimpleTable
              className="rounded-none border-0"
              maxHeight={300}
              rows={t.length}
              // Accepted is the verdict (a 200 can carry an application's rejection); Outcome is the transport result.
              columns={['length', 'phase', 'accepted', 'outcome', 'error', 'http_status', 'latency_ms', 'reply_length', 'needle_found']}
              render={{ outcome: (v, row) => <OutcomeBadge outcome={String(v)} code={row.error_code as string} status={row.http_status as number} />, length: (v) => fmtInt(Number(v)) }}
            />
          </Card>
        </div>
      )}

      {(t.edge?.length ?? 0) > 0 && (
        <Card title="Edge-Case Inputs" bodyClassName="p-0">
          <SimpleTable className="rounded-none border-0" rows={t.edge} render={{ outcome: (v, row) => <OutcomeBadge outcome={String(v)} code={row.error_code as string} status={row.http_status as number} />, case: (v) => <Badge>{String(v)}</Badge> }} />
        </Card>
      )}

      {(t.burst?.length ?? 0) > 0 && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <ChartCard title="Bursts of Simultaneous Requests" legend={STACK_KEYS}>
            <StackedStatusBars data={t.burst} xKey="level" xLabel="Simultaneous Requests" keys={STACK_KEYS} />
          </ChartCard>
          <Card title="Burst Levels" bodyClassName="p-0">
            <SimpleTable className="rounded-none border-0" rows={t.burst} />
          </Card>
        </div>
      )}

      {(t.ramp?.length ?? 0) > 0 && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <ChartCard title="Rate Ramp" subtitle={`Requests per ${display(t.ramp[0].unit)}`} legend={STACK_KEYS}>
            <StackedStatusBars data={t.ramp} xKey="rate" xLabel={headline(`requests per ${display(t.ramp[0].unit)}`)} keys={STACK_KEYS} />
          </ChartCard>
          <Card title="Rate Steps" bodyClassName="p-0">
            <SimpleTable className="rounded-none border-0" rows={t.ramp} />
          </Card>
        </div>
      )}

      {Object.keys(headers).length > 0 && (
        <Card title="Rate-Limit Headers (Last Seen)">
          <KV data={headers} mono />
        </Card>
      )}
    </div>
  )
}
