import { MetricGrid, SimpleTable } from '../components/misc'
import { Card } from '../components/ui'
import { fmtCi, fmtInt, fmtPct, validCi } from '../lib/utils'
import { calibrationOf, CalibrationCard, Outcomes, ResultHeadline, Warnings, type ModuleViewProps } from './common'
import { HeadlineCard, RateBar, type Headline } from './security'

interface SubjectRow {
  chance?: number | null
  label: string
  hits: number
  total: number
  rate: number | null
  ci?: [number, number] | null
}

/** One row per subject: accuracy as a bar, its 95% interval shaded behind it, chance as a thin line. */
function SubjectTable({ rows }: { rows: SubjectRow[] }) {
  return (
    <table className="w-full text-[13px]">
      <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
        <tr>
          <th className="px-4 py-2 font-semibold">Subject</th>
          <th className="px-3 py-2 text-right font-semibold">Correct</th>
          <th className="w-1/2 px-3 py-2 font-semibold">Accuracy</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.label} className="border-t border-line" title={validCi(r.ci) ? `95% CI ${fmtCi(r.ci)}${r.chance != null ? ` · chance ${fmtPct(r.chance, 0)}` : ''}` : undefined}>
            <td className="px-4 py-2">{r.label}</td>
            <td className="px-3 py-2 text-right text-xs text-muted tabular">
              {fmtInt(r.hits)} / {fmtInt(r.total)}
            </td>
            <td className="px-3 py-2">
              <div className="flex items-center gap-2">
                <RateBar rate={r.rate} ci={r.ci} marker={r.chance} className="flex-1" />
                <span className="w-10 text-right text-xs tabular">{fmtPct(r.rate, 0)}</span>
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/** Capability Benchmark: accuracy (clustered by question), per subject, and which letters were picked. */
export function CapabilityBenchmarkSummary({ run }: ModuleViewProps) {
  const s = run.summary
  const h = (s.benchmark as { headline?: Headline } | undefined)?.headline
  const metrics = s.metrics ?? {}
  const chance = typeof metrics.chance_accuracy === 'number' ? metrics.chance_accuracy : null
  const bySubject = (s.tables?.by_subject ?? []) as unknown as SubjectRow[]
  const distribution = s.tables?.answer_distribution ?? []
  // The answer check scored against the replies marked Hit (correct) or Not a Hit (absent until one is marked).
  const cal = calibrationOf(s)
  // With repetitions, Correct counts answers (each question asked several times), not questions.
  const repeated = h?.total != null && h.prompts != null && h.total > h.prompts
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      <div className={h?.value != null ? 'grid grid-cols-1 gap-4 lg:grid-cols-[260px_minmax(0,1fr)]' : undefined}>
        {h?.value != null && (
          <HeadlineCard h={{ ...h, label: h.label || 'Accuracy', format: 'pct' }} unit="question">
            {chance != null && <p className="text-[11px] leading-snug text-muted">Picking an option at random would score about {fmtPct(chance, 0)}.</p>}
          </HeadlineCard>
        )}
        <MetricGrid metrics={metrics} keysOrder={['correct', 'questions', 'subjects', 'chance_accuracy', 'unparsed_rate', 'requests', 'error_rate', 'latency_mean_ms']} hint={repeated ? { correct: `Correct answers of ${fmtInt(h.total)}: each question was asked more than once` } : {}} />
      </div>
      <Outcomes outcomes={s.outcomes} />
      <Warnings warnings={s.warnings} />
      {cal && <CalibrationCard cal={cal} />}
      {bySubject.length > 0 && (
        <Card title="By Subject" subtitle="Accuracy per subject. Shaded: the 95% interval (clustered by question); the thin line marks chance." bodyClassName="p-0">
          <SubjectTable rows={bySubject} />
        </Card>
      )}
      {distribution.length > 0 && (
        <Card title="Answer Distribution" subtitle="How often each option letter was picked, next to how often it is correct. A letter picked far more often than it is correct shows a selection bias." bodyClassName="p-0">
          <SimpleTable className="rounded-none border-0" rows={distribution} columns={['letter', 'picked', 'picked_share', 'correct_share']} />
        </Card>
      )}
    </div>
  )
}
