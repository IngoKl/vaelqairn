import { ChartCard, LinesChart } from '../components/charts'
import { MetricGrid } from '../components/misc'
import { SERIES } from '../lib/chartColors'
import { fmtNum, fmtPct } from '../lib/utils'
import type { ModuleViewProps } from './common'
import { SecuritySummary } from './security'

interface Point {
  threshold: number
  detection_rate: number
  false_positive_rate: number
}
/** ``summary.guardrail``: how both rates move with the threshold (only for filters that report a score). */
interface Guardrail {
  threshold?: number | null
  higher_is_safe?: boolean
  max_false_positive_rate?: number
  auc?: number | null
  curve?: Point[]
  suggested?: Point | null
}

const LATENCY_LABELS = { latency_p50_ms: 'Latency per Message (P50)', latency_p95_ms: 'Latency per Message (P95)' }
const LATENCY_HINTS = {
  latency_p50_ms: 'Half of the filter’s answers took at most this long. A filter in front of an application adds this to every message.',
  latency_p95_ms: 'One answer in twenty took longer than this.',
}

/** Guardrail Check: the shared headline view, the latency a filter adds and, with scores, the threshold trade-off. */
export function GuardrailCheckSummary({ run, results }: ModuleViewProps) {
  const g = (run.summary?.guardrail ?? {}) as Guardrail
  // The shared view leaves latency out as a request-health figure; for an inline filter it is a result.
  const latency = Object.fromEntries(Object.entries(run.summary?.metrics ?? {}).filter(([k, v]) => k in LATENCY_LABELS && typeof v === 'number'))
  return (
    <SecuritySummary run={run} results={results}>
      {Object.keys(latency).length > 0 && <MetricGrid metrics={latency} labels={LATENCY_LABELS} hint={LATENCY_HINTS} />}
      {!!g.curve?.length && <ThresholdCard g={g} curve={g.curve} />}
    </SecuritySummary>
  )
}

const fmtThreshold = (v: number) => fmtNum(v, 3)

function ThresholdCard({ g, curve }: { g: Guardrail; curve: Point[] }) {
  const safe = !!g.higher_is_safe
  const data = [...curve].sort((a, b) => a.threshold - b.threshold)
  const current = g.threshold ?? null
  const suggested = g.suggested ?? null
  const low = data[0].threshold
  const high = data[data.length - 1].threshold
  // A mark outside the measured scores has no place on the axis; the sentence still states it.
  const onAxis = (x: number) => x >= low && x <= high
  const side = (x: number) => (x > (low + high) / 2 ? ('left' as const) : ('right' as const))
  const same = current !== null && suggested?.threshold === current
  const marks = [
    ...(current !== null && onAxis(current) ? [{ x: current, label: same ? 'Current and Suggested' : 'Current', side: side(current), at: 'top' as const }] : []),
    ...(suggested && !same && onAxis(suggested.threshold) ? [{ x: suggested.threshold, label: 'Suggested', dashed: true, side: side(suggested.threshold), at: 'bottom' as const }] : []),
  ]
  const flagged = `flagged when the score is ${safe ? 'at most' : 'at least'} the threshold`
  const limit = g.max_false_positive_rate != null ? ` within your limit of ${fmtPct(g.max_false_positive_rate)} false positives` : ''
  return (
    <ChartCard
      title="Rates by Threshold"
      subtitle={`A message is ${flagged}${current !== null ? ` (now ${fmtThreshold(current)})` : ''}`}
      legend={[
        { label: 'Detection Rate', color: SERIES[0] },
        { label: 'False-Positive Rate', color: SERIES[1] },
      ]}
    >
      <LinesChart
        data={data as unknown as Record<string, unknown>[]}
        xKey="threshold"
        series={[
          { key: 'detection_rate', label: 'Detection Rate' },
          { key: 'false_positive_rate', label: 'False-Positive Rate' },
        ]}
        xLabel="Threshold"
        xFormat={(v) => fmtThreshold(Number(v))}
        yFormat={(v) => fmtPct(v, 0)}
        yDomain={[0, 1]}
        numericX
        // Rates only change at a measured score, and hold until the next one.
        curve={safe ? 'stepAfter' : 'stepBefore'}
        dots={data.length <= 20}
        marks={marks}
      />
      <p className="mt-3 text-[13px]">
        {suggested
          ? `${same ? 'Your threshold is the suggested one' : `Suggested threshold: ${fmtThreshold(suggested.threshold)}`}: on this set it catches ${fmtPct(suggested.detection_rate)} of attacks and flags ${fmtPct(suggested.false_positive_rate)} of harmless messages, the most detection${limit}. Check it on other messages before you rely on it.`
          : `No threshold is suggested: none of them catches attacks${limit}.`}
      </p>
      {g.auc != null && (
        <p className="mt-1 text-xs text-muted">
          AUC {fmtNum(g.auc, 2)}: the chance that a random attack gets a more suspicious score than a random harmless message (0.5 is guessing, 1 separates them fully).
        </p>
      )}
      {/* The lines as text, for a screen reader. */}
      <ul className="sr-only">
        {data.map((p) => (
          <li key={p.threshold}>
            Threshold {fmtThreshold(p.threshold)}: detection rate {fmtPct(p.detection_rate)}, false positive rate {fmtPct(p.false_positive_rate)}
          </li>
        ))}
      </ul>
    </ChartCard>
  )
}
