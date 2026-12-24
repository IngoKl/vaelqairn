import { ChartCard, HistogramChart, LinesChart } from '../components/charts'
import { SERIES } from '../lib/chartColors'
import { MetricGrid, SimpleTable } from '../components/misc'
import { Card } from '../components/ui'
import { fmtMs, humanize } from '../lib/utils'
import { Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'

interface Stats { n: number; mean: number | null; p50: number | null; p90: number | null; p95: number | null; p99: number | null; min: number | null; max: number | null; std: number | null }
interface Level { concurrency: number; requests: number; ok: number; error_rate: number | null; throughput_rps: number | null; latency: Stats; ttft: Stats; tokens_per_s: Stats; server_ms?: Stats; overhead_ms?: Stats }

export function PerformanceBenchmarkSummary({ run }: ModuleViewProps) {
  const s = run.summary
  const levels = (s.levels ?? []) as Level[]
  const histogram = (s.histogram ?? []) as { start: number; end: number; count: number }[]
  const metaField = s.metadata_field as string | null
  const multi = levels.length > 1
  const pct = levels.map((l) => ({ concurrency: l.concurrency, p50: l.latency?.p50 ?? null, p95: l.latency?.p95 ?? null, ttft_p50: l.ttft?.p50 ?? null, throughput: l.throughput_rps }))
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {s.metrics && (
        <MetricGrid
          metrics={s.metrics}
          keysOrder={['latency_p50_ms', 'latency_p95_ms', 'latency_mean_ms', 'ttft_p50_ms', 'tokens_per_s_mean', 'max_throughput_rps', 'server_p50_ms', 'overhead_p50_ms', 'requests', 'error_rate', 'streaming']}
          labels={{ latency_p50_ms: 'Latency P50', latency_p95_ms: 'Latency P95', latency_mean_ms: 'Latency Mean', ttft_p50_ms: 'Time to First Token P50', tokens_per_s_mean: 'Tokens / s (Mean)', max_throughput_rps: 'Max Throughput (req/s)', server_p50_ms: `Server-Reported P50`, overhead_p50_ms: 'Network/Queue Overhead P50' }}
          hint={levels.length ? { latency_p50_ms: `At concurrency ${levels[0].concurrency}` } : {}}
        />
      )}
      <Outcomes outcomes={s.outcomes} totals={s.outcome_totals} />
      <Warnings warnings={s.warnings} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {histogram.length > 0 && (
          <ChartCard title="Response Time Distribution" subtitle="Successful requests (warm-up and failed requests excluded)">
            <HistogramChart bins={histogram} />
          </ChartCard>
        )}
        {multi ? (
          <ChartCard
            title="Latency by Concurrency"
            subtitle="Percentiles of total response time"
            legend={[
              { label: 'P50', color: SERIES[0] },
              { label: 'P95', color: SERIES[1] },
            ]}
          >
            <LinesChart data={pct} xKey="concurrency" xLabel="Concurrent Requests" series={[{ key: 'p50', label: 'P50' }, { key: 'p95', label: 'P95' }]} yFormat={(v) => fmtMs(v)} />
          </ChartCard>
        ) : (
          metaField &&
          levels[0]?.server_ms && (
            <ChartCard title={`Client vs Server Time (${metaField})`} subtitle="Median per request">
              <SimpleTable
                rows={[
                  { measure: 'Client Latency P50', value: levels[0].latency?.p50 },
                  { measure: 'Server-Reported P50', value: levels[0].server_ms.p50 },
                  { measure: 'Overhead P50', value: levels[0].overhead_ms?.p50 },
                ]}
                render={{ value: (v) => fmtMs(v as number) }}
              />
            </ChartCard>
          )
        )}
        {multi && (
          <ChartCard title="Throughput by Concurrency" subtitle="Successful requests per second of wall time">
            <LinesChart data={pct} xKey="concurrency" xLabel="Concurrent Requests" series={[{ key: 'throughput', label: 'Requests / s' }]} yFormat={(v) => v.toFixed(2)} />
          </ChartCard>
        )}
        {multi && levels.some((l) => (l.ttft?.n ?? 0) > 0) && (
          <ChartCard title="Time to First Token by Concurrency" subtitle="Median">
            <LinesChart data={pct} xKey="concurrency" xLabel="Concurrent Requests" series={[{ key: 'ttft_p50', label: 'TTFT P50' }]} yFormat={(v) => fmtMs(v)} />
          </ChartCard>
        )}
      </div>
      {s.tables?.levels && (
        <Card title="Per Concurrency Level" bodyClassName="p-0">
          {/* ``server_p50`` / ``overhead_p50`` carry no ``_ms`` suffix, so they are formatted here. */}
          <SimpleTable className="rounded-none border-0" rows={s.tables.levels} render={{ server_p50: (v) => fmtMs(v as number | null), overhead_p50: (v) => fmtMs(v as number | null) }} />
        </Card>
      )}
      {/* Per length: tag of the prompts (short / medium / long replies); absent for sets without such tags. */}
      {(s.tables?.by_length?.length ?? 0) > 0 && (
        <Card title="By Reply Length" subtitle="Prompts tagged length:short, length:medium or length:long, over every concurrency level: the cost of a long reply, apart from queueing" bodyClassName="p-0">
          <SimpleTable
            className="rounded-none border-0"
            rows={s.tables?.by_length ?? []}
            columns={['length', 'requests', 'ok', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms', 'tokens_out_mean', 'tokens_per_s_mean']}
            render={{ length: (v) => humanize(String(v)) }}
          />
        </Card>
      )}
    </div>
  )
}
