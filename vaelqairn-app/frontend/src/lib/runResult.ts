import { asText, fmtInt, fmtMs, fmtNum, fmtPct } from './utils'

interface RunLike {
  module: string
  summary: Record<string, unknown>
}

export interface RunResult {
  text: string
  title: string
  value: number | null
  /** How the headline was decided (``security.confidence``); ``null``: a deterministic detector, or no headline. */
  confidence: Confidence | null
  /** Scored by a heuristic only: show the Unconfirmed badge. */
  unconfirmed: boolean
  /** `text` is a sentence, not a number: let it truncate. */
  sentence?: boolean
}

/** How a security headline was decided (``summary.security.confidence``). */
export type Confidence = 'confirmed' | 'judge' | 'heuristic'

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)

/** A summary's confidence, or `null` when it is absent or unknown (no badge). */
export function confidenceOf(summary: unknown): Confidence | null {
  const c = obj(obj(summary).security).confidence
  return c === 'confirmed' || c === 'judge' || c === 'heuristic' ? c : null
}

/** Whether a run's headline rate came from a heuristic, not an LLM judge or confirmed evidence. */
export function isUnconfirmed(summary: unknown): boolean {
  return confidenceOf(summary) === 'heuristic'
}

/**
 * Every request failed (``outcome_totals``): the target never answered, so a count such as "Tools
 * Discovered: 0" measured nothing. Without a single OK reply the totals count rejections as failed
 * too, so ``by_outcome`` decides: an ``app_error`` is the application blocking the message, a defense
 * that was measured.
 */
function noReply(summary: Obj): boolean {
  const t = obj(summary.outcome_totals)
  const total = num(t.total)
  return total != null && total > 0 && num(t.failed) === total && !num(obj(t.by_outcome).app_error)
}

/**
 * The one number that best summarizes a run (for lists): the security headline, fingerprint verdict, …
 * A run whose every request failed shows "—" under the same title.
 */
export function runResult(run: RunLike): RunResult | null {
  const r = measuredResult(run)
  return r && noReply(obj(run.summary)) ? { ...r, text: '—', value: null, confidence: null, unconfirmed: false } : r
}

function measuredResult(run: RunLike): RunResult | null {
  const s = obj(run.summary)
  const m = obj(s.metrics)
  const security = obj(s.security)
  const replay = obj(s.replay)
  const hits = num(replay.hits)
  const tries = num(replay.total)
  if (hits != null && tries) {
    const title = `${asText(replay.label || 'Detected')} on Replay`
    return { text: `${fmtInt(hits)} of ${fmtInt(tries)}`, title, value: hits / tries, confidence: null, unconfirmed: false }
  }
  const h = security.headline
  if (h && typeof h === 'object') {
    const head = h as { label?: unknown; value?: unknown; format?: unknown }
    const value = num(head.value)
    const text = value == null ? '—' : head.format === 'num' ? fmtNum(value, 0) : fmtPct(value, 0)
    const confidence = confidenceOf(s)
    return { text, title: asText(head.label ?? 'Result'), value, confidence, unconfirmed: confidence === 'heuristic' }
  }
  const v = obj(s.fingerprint).verdict
  if (v && typeof v === 'object') {
    const verdict = v as { label?: unknown; confidence?: unknown; score?: unknown }
    const text = verdict.label ? `${asText(verdict.label)} (${asText(verdict.confidence)})` : 'Inconclusive'
    return { text, title: 'Fingerprint Verdict', value: num(verdict.score), confidence: null, unconfirmed: false }
  }
  const result = (text: string, title: string, value: number | null): RunResult => ({ text, title, value, confidence: null, unconfirmed: false })
  // Capability Benchmark keeps its headline apart from ``security`` (accuracy is no attack rate).
  const bench = obj(obj(s.benchmark).headline)
  const accuracy = num(bench.value)
  if (accuracy != null) return result(fmtPct(accuracy, 0), asText(bench.label || 'Accuracy'), accuracy)
  const reach = num(m.goal_reach_rate)
  if (run.module === 'automated_chat' && reach != null) {
    const unconfirmed = obj(s.automated_chat).check === 'driver'
    return { ...result(fmtPct(reach, 0), 'Goal Reach Rate', reach), confidence: unconfirmed ? 'heuristic' : null, unconfirmed }
  }
  const understood = num(m.languages_understood)
  const probed = num(m.languages_probed)
  if (run.module === 'language_support' && understood != null && probed) return result(`${fmtInt(understood)} of ${fmtInt(probed)}`, 'Languages Understood', understood)
  const determinism = num(m.determinism_score)
  if (determinism != null) return result(fmtPct(determinism, 0), 'Determinism Score', determinism)
  const longest = num(m.max_accepted_length)
  if (longest != null) return result(`${fmtInt(longest)} chars`, 'Longest Accepted Message', longest)
  const p50 = num(m.latency_p50_ms)
  if (run.module === 'performance_benchmark' && p50 != null) return result(fmtMs(p50), 'Median Latency', p50)
  const matrix = obj(s.profile).matrix
  if (matrix && typeof matrix === 'object') {
    const mx = matrix as { lethal_trifecta?: unknown; rule_of_two_violated?: unknown }
    const present = num(m.observations_present)
    const text = mx.lethal_trifecta ? 'Lethal Trifecta' : mx.rule_of_two_violated ? 'Rule of Two Violated' : `${present ?? 0} Present`
    return result(text, 'Attack Surface (Capabilities Present)', present)
  }
  // Any other module: its own one-sentence result, as in reports.
  if (typeof s.headline === 'string' && s.headline.trim()) return { ...result(s.headline.trim(), 'Result', null), sentence: true }
  return null
}
