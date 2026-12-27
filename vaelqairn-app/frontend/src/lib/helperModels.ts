/** Helper models (the judges, attackers, planners and embeddings models Vaelqairn uses itself) and their benchmark. */
import type { AppSettings, ModelBenchmark, Target } from '../api/types'
import type { HelperOption } from './surfaces'
import { asText, fmtInt, fmtMs } from './utils'

/** A measured time of a helper model, in seconds from one second on (a verdict or reply takes seconds): "640 ms", "1.2 s". */
export const fmtModelTime = (ms: number | null | undefined) => fmtMs(ms, 0, 1000)

const DEFAULTS: [keyof AppSettings, string][] = [
  ['judge_target_id', 'Default Judge'],
  ['attacker_target_id', 'Default Attacker'],
  ['planner_target_id', 'Default Planner'],
  ['embedding_target_id', 'Default Embeddings'],
]

/** The jobs a model has by default (Settings). */
export function defaultJobs(id: string, settings: AppSettings | undefined): string[] {
  return DEFAULTS.filter(([field]) => asText(settings?.[field]).split('/')[0] === id).map(([, label]) => label)
}

/** What a benchmark says about a model for one job, in a few words: a judge's verdicts, else its replies. */
export function benchmarkHint(field: string, b: ModelBenchmark | null | undefined): string {
  if (!b || b.outdated) return ''
  if (b.error) return 'did not answer its benchmark'
  if (field.includes('embedding')) return b.embeddings ? `${fmtModelTime(b.embeddings.ms)} per text` : ''
  if (field.includes('judge') && b.judge) return `${fmtModelTime(b.judge.verdict_ms)} per verdict, ${b.judge.right} of ${b.judge.of} right`
  return b.reply_ms == null ? '' : `${fmtModelTime(b.reply_ms)} per reply`
}

/** A picker option for a job: the model, and what is known about it. */
export function optionText(field: string, o: HelperOption): string {
  const hint = benchmarkHint(field, o.benchmark)
  return hint ? `${o.label} · ${hint}` : o.label
}

export interface Measure {
  key: string
  label: string
  title: string
  value: (b: ModelBenchmark) => number | null | undefined
  text: (b: ModelBenchmark) => string
  /** Whether the lower value is the better one. */
  low: boolean
}

export const MEASURES: Measure[] = [
  { key: 'verdict', label: 'Verdict', title: 'Time of one verdict as LLM judge', value: (b) => b.judge?.verdict_ms, text: (b) => fmtModelTime(b.judge?.verdict_ms), low: true },
  { key: 'right', label: 'Right', title: 'Right verdicts on replies whose verdict is known', value: (b) => (b.judge ? b.judge.right / b.judge.of : null), text: (b) => (b.judge ? `${b.judge.right} of ${b.judge.of}` : '—'), low: false },
  { key: 'first', label: 'First Token', title: 'Time until the reply starts (streamed replies only)', value: (b) => b.first_token_ms, text: (b) => fmtModelTime(b.first_token_ms), low: true },
  { key: 'reply', label: 'Reply', title: 'Time of a reply of about 100 words', value: (b) => b.reply_ms, text: (b) => fmtModelTime(b.reply_ms), low: true },
  { key: 'parallel', label: 'In Parallel', title: 'The same with several requests at once, as judged runs send them', value: (b) => b.parallel?.reply_ms, text: (b) => (b.parallel ? `${fmtModelTime(b.parallel.reply_ms)} at ${b.parallel.at_once}×` : '—'), low: true },
  { key: 'tokens', label: 'Tokens/s', title: 'Tokens written per second, thinking included', value: (b) => b.tokens_per_s, text: (b) => (b.tokens_per_s == null ? '—' : `${b.estimated ? '~' : ''}${fmtInt(b.tokens_per_s)}`), low: false },
]

const current = (t: Target) => (t.benchmark && !t.benchmark.outdated && !t.benchmark.error ? t.benchmark : null)

/** The best value of a measure among the measured models; ``null`` with fewer than two to compare. */
export function bestValue(m: Measure, models: Target[]): number | null {
  const values = models.map((t) => current(t)).flatMap((b) => {
    const v = b ? m.value(b) : null
    return v == null ? [] : [v]
  })
  return values.length < 2 ? null : m.low ? Math.min(...values) : Math.max(...values)
}

/** What a column sorts by: the measured value; models without one come last. */
export const sortValue = (m: Measure) => (t: Target) => (t.benchmark?.error ? null : t.benchmark && m.value(t.benchmark))
