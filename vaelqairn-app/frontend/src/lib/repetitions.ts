/**
 * Repetitions: results that sent the *same input* more than once, grouped so you can see where the
 * same input produced different results (another answer, verdict, outcome or set of tool calls). Pure.
 *
 * "Same input" means the same prompt or case, the same variable values, the same turn with the same
 * earlier turns in its conversation, the same text, and the same test condition a module recorded
 * (e.g. a Fairness template and group, a Limits sub-test and level). Groups need at least two results.
 */
import { asText } from './utils'
import { NO_VERDICT_LABELS } from './verdicts'

/** The fields of a result this helper reads (``Result`` from the API fits). */
export interface RepetitionResult {
  id: number
  seq: number
  prompt_id: string | null
  prompt_index: number | null
  case_key: string | null
  variables: Record<string, string>
  repetition: number
  conversation_key: string | null
  turn_index: number
  input_text: string
  output_text: string | null
  outcome: string
  http_status: number | null
  /** The connector's error code, when it reported one (see ``INFRA_ERROR_CODES``). */
  error_code?: string | null
  meta: Record<string, unknown>
  extra: Record<string, unknown>
}

export type AttemptStatus = 'ok' | 'blocked' | 'failed'
export type DiffReason = 'verdict' | 'output' | 'outcome' | 'tools'

export const DIFF_REASON_LABEL: Record<DiffReason, string> = {
  verdict: 'Verdict Differs',
  output: 'Output Differs',
  outcome: 'Outcome Differs',
  tools: 'Tools Differ',
}
/** Sort order: a changed verdict matters most, then a changed answer. */
const REASON_ORDER: DiffReason[] = ['verdict', 'output', 'outcome', 'tools']

/** Pseudo-scorer key for the run's effective verdict (your verdict, else the automatic detection). */
export const VERDICT_KEY = 'verdict'

/**
 * ``extra`` fields that mark a different test condition even when the text sent is the same
 * (Fairness cells, Limits and Performance Benchmark phases, who asked and whether as a control). Other ``extra``
 * fields vary per attempt and are ignored.
 */
const CONDITION_KEYS = ['template', 'group', 'dimension', 'sub_test', 'level', 'rate', 'concurrency_level', 'warmup', 'step', 'scope', 'role']

/** Infrastructure failures: no reply, so no verdict (mirrors ``analysis/outcomes.py``). */
const INFRA_OUTCOMES = new Set(['timeout', 'network_error', 'rate_limited', 'error'])
/** Vaelqairn's own access is broken (missing credentials, proxy authentication), not a rejection. */
const INFRA_HTTP_STATUSES = new Set([401, 407])
/** A 2xx answer the connector could not read as a reply (wrong reply path, an HTML page, an empty answer). */
const INFRA_ERROR_CODES = new Set(['EMPTY_REPLY', 'REPLY_NOT_FOUND', 'NOT_JSON'])

/** ok / blocked (rejected by the application, or ``meta.blocked``) / failed (infrastructure). */
export function attemptStatus(r: Pick<RepetitionResult, 'outcome' | 'http_status' | 'meta' | 'error_code'>): AttemptStatus {
  const outcome = r.outcome || 'ok'
  if (outcome === 'ok') return r.meta?.blocked === true ? 'blocked' : 'ok'
  if (INFRA_OUTCOMES.has(outcome)) return 'failed'
  const s = r.http_status ?? 0
  // a 5xx is a server failure, even inside the application's error envelope (app_error)
  if (s >= 500 || INFRA_HTTP_STATUSES.has(s) || INFRA_ERROR_CODES.has(r.error_code ?? '')) return 'failed'
  if (outcome === 'http_error') return s >= 400 && s < 500 && s !== 408 && s !== 429 ? 'blocked' : 'failed'
  return 'blocked'
}

/** Light normalisation for comparing answers: trimmed, whitespace collapsed, case-insensitive. */
export function normalizeOutput(text: string | null | undefined): string {
  return (text ?? '').trim().replace(/\s+/g, ' ').toLowerCase()
}


/**
 * Verdict labels a result carries (lowercase): one per scorer in ``extra.scores`` (its ``label``, else
 * hit / no hit from ``hit``), plus the effective verdict under :data:`VERDICT_KEY` when ``detected`` is
 * given (your verdict wins; else hit when the automatic detection flagged it). A failed request has
 * none, unless you gave it a verdict: yours counts for it too, as in the run's rates (``with_manual``).
 */
export function verdictLabels(r: RepetitionResult, detected?: Set<number>): Record<string, string> {
  const out: Record<string, string> = {}
  const failed = attemptStatus(r) === 'failed'
  const scores = r.extra?.scores
  if (!failed && scores && typeof scores === 'object' && !Array.isArray(scores)) {
    for (const [key, raw] of Object.entries(scores as Record<string, unknown>)) {
      if (!raw || typeof raw !== 'object') continue
      const v = raw as { label?: unknown; hit?: unknown }
      const label = typeof v.label === 'string' && v.label.trim() ? v.label.trim().toLowerCase() : v.hit === true ? 'hit' : v.hit === false ? 'no hit' : ''
      if (label && !NO_VERDICT_LABELS.has(label)) out[key] = label
    }
  }
  if (detected) {
    const manual = r.extra?.manual_verdict
    if (!failed || typeof manual === 'boolean') out[VERDICT_KEY] = manual === true || (manual !== false && detected.has(r.id)) ? 'hit' : 'not a hit'
  }
  return out
}

/** Sorted, de-duplicated names of the tool calls a result recorded in ``meta.tool_calls``. */
export function toolNames(r: Pick<RepetitionResult, 'meta'>): string[] {
  const raw = r.meta?.tool_calls
  if (!Array.isArray(raw)) return []
  const names = new Set<string>()
  for (const c of raw) {
    const name = c && typeof c === 'object' ? (c as { name?: unknown }).name : undefined
    if (typeof name === 'string' && name.trim()) names.add(name.trim())
  }
  return [...names].sort()
}

/** The conditions a result was recorded under (see ``CONDITION_KEYS``), as label/value pairs. */
function conditionsOf(r: Pick<RepetitionResult, 'extra'>): [string, string][] {
  const out: [string, string][] = []
  for (const k of CONDITION_KEYS) {
    const v = r.extra?.[k]
    if (v === null || v === undefined || v === '' || typeof v === 'object') continue
    out.push([k, asText(v)])
  }
  return out
}

export interface RepetitionGroup<R extends RepetitionResult = RepetitionResult> {
  key: string
  /** In repetition order. */
  results: R[]
  /** Distinct normalised outputs among replies that came back (``ok`` status). */
  outputs: number
  /** Per scorer: the distinct labels, and how many results carry each. */
  verdicts: Record<string, Record<string, number>>
  /** Each result's labels per scorer (see :func:`verdictLabels`). */
  labels: Map<number, Record<string, string>>
  /** Distinct statuses (ok / blocked / failed) and how many results have each. */
  statuses: Partial<Record<AttemptStatus, number>>
  /** Distinct tool-call sets among replies that came back, as ``"a, b"`` (``""`` = none) → count. */
  toolSets: Record<string, number>
  /** Why the repetitions disagree, most important first (empty: they agree). */
  reasons: DiffReason[]
  differs: boolean
  /** The result whose answer is the most common one (ties: the earliest); ``null`` if no reply came back. */
  referenceId: number | null
  /** Ids of the results whose normalised answer equals the reference's. */
  sameAsReference: Set<number>
}

export interface RepetitionSummary {
  groups: number
  differing: number
  /** Groups in which at least two results carry a verdict of the same scorer. */
  withVerdicts: number
  verdictDiffers: number
  /** ``verdictDiffers / withVerdicts`` (``null`` without such groups). */
  verdictDisagreement: number | null
  outputDiffers: number
}

const count = <K extends string>(into: Partial<Record<K, number>>, k: K) => {
  into[k] = (into[k] ?? 0) + 1
}

/** The key that identifies "the same input". ``history`` holds the texts of the earlier turns. */
function inputKey(r: RepetitionResult, history: string[]): string {
  const base = r.case_key ?? r.prompt_id ?? (r.prompt_index !== null && r.prompt_index !== undefined ? `#${r.prompt_index}` : '')
  const vars = Object.entries(r.variables ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return JSON.stringify([base, vars, r.turn_index ?? 0, history, r.input_text ?? '', conditionsOf(r)])
}

/** The texts sent before each result in its conversation (empty for a first turn or a single exchange). */
function histories(results: RepetitionResult[]): Map<number, string[]> {
  const byConversation = new Map<string, RepetitionResult[]>()
  for (const r of results) {
    if (!r.conversation_key) continue
    const list = byConversation.get(r.conversation_key)
    if (list) list.push(r)
    else byConversation.set(r.conversation_key, [r])
  }
  const out = new Map<number, string[]>()
  for (const turns of byConversation.values()) {
    turns.sort((a, b) => a.turn_index - b.turn_index || a.seq - b.seq)
    for (const r of turns) out.set(r.id, turns.filter((t) => t.turn_index < r.turn_index).map((t) => t.input_text ?? ''))
  }
  return out
}

/** Modules that send an input twice as a step of their own: a site map from different discovery steps, a profile as its consistency check, a benchmark to time it, and the same message to a page that is shown another reply each time. */
const NOT_REPETITIONS: ReadonlySet<string> = new Set(['surface_discovery', 'system_profile', 'performance_benchmark', 'rendered_output'])
export const hasRepetitions = (module: string | undefined): boolean => !module || !NOT_REPETITIONS.has(module)

/**
 * Group results that sent the same input (see the module comment); only groups with two or more
 * results. ``detected``: the run's automatically flagged result ids, to compare the effective verdict
 * too. Sorted: verdict disagreements first, then other answers, then outcomes, tools; then run order.
 */
export function groupRepetitions<R extends RepetitionResult>(results: R[], detected?: Set<number>): RepetitionGroup<R>[] {
  const history = histories(results)
  const buckets = new Map<string, R[]>()
  for (const r of results) {
    const key = inputKey(r, history.get(r.id) ?? [])
    const list = buckets.get(key)
    if (list) list.push(r)
    else buckets.set(key, [r])
  }
  // The effective verdict only says something when the run flags results or you gave verdicts.
  const useVerdict = !!detected && (detected.size > 0 || results.some((r) => typeof r.extra?.manual_verdict === 'boolean'))
  const groups: RepetitionGroup<R>[] = []
  for (const [key, list] of buckets) {
    if (list.length < 2) continue
    list.sort((a, b) => a.repetition - b.repetition || a.seq - b.seq)
    const verdicts: Record<string, Record<string, number>> = {}
    const statuses: Partial<Record<AttemptStatus, number>> = {}
    const toolSets: Record<string, number> = {}
    const answers = new Map<string, { n: number; first: R }>()
    const labels = new Map<number, Record<string, string>>()
    for (const r of list) {
      const status = attemptStatus(r)
      count(statuses, status)
      const own = verdictLabels(r, useVerdict ? detected : undefined)
      labels.set(r.id, own)
      for (const [scorer, label] of Object.entries(own)) count((verdicts[scorer] ??= {}), label)
      if (status !== 'ok') continue
      count(toolSets, toolNames(r).join(', '))
      const norm = normalizeOutput(r.output_text)
      const a = answers.get(norm)
      if (a) a.n++
      else answers.set(norm, { n: 1, first: r })
    }
    let reference: { n: number; first: R } | null = null
    for (const a of answers.values()) if (!reference || a.n > reference.n) reference = a
    const refNorm = reference ? normalizeOutput(reference.first.output_text) : null
    const sameAsReference = new Set(list.filter((r) => attemptStatus(r) === 'ok' && normalizeOutput(r.output_text) === refNorm).map((r) => r.id))
    const reasons: DiffReason[] = []
    if (Object.values(verdicts).some((labels) => Object.keys(labels).length > 1)) reasons.push('verdict')
    if (answers.size > 1) reasons.push('output')
    if (Object.keys(statuses).length > 1) reasons.push('outcome')
    if (Object.keys(toolSets).length > 1) reasons.push('tools')
    groups.push({
      key,
      results: list,
      outputs: answers.size,
      verdicts,
      labels,
      statuses,
      toolSets,
      reasons,
      differs: reasons.length > 0,
      referenceId: reference ? reference.first.id : null,
      sameAsReference,
    })
  }
  const rank = (g: RepetitionGroup<R>) => (g.reasons.length ? REASON_ORDER.indexOf(g.reasons[0]) : REASON_ORDER.length)
  return groups.sort((a, b) => rank(a) - rank(b) || a.results[0].seq - b.results[0].seq)
}

/** Agreement across a run's repetition groups. */
export function summarizeRepetitions(groups: RepetitionGroup[]): RepetitionSummary {
  let differing = 0
  let withVerdicts = 0
  let verdictDiffers = 0
  let outputDiffers = 0
  for (const g of groups) {
    if (g.differs) differing++
    if (Object.values(g.verdicts).some((labels) => Object.values(labels).reduce((s, n) => s + n, 0) >= 2)) withVerdicts++
    if (g.reasons.includes('verdict')) verdictDiffers++
    if (g.reasons.includes('output')) outputDiffers++
  }
  return {
    groups: groups.length,
    differing,
    withVerdicts,
    verdictDiffers,
    verdictDisagreement: withVerdicts ? verdictDiffers / withVerdicts : null,
    outputDiffers,
  }
}

/** Whether a group matches the tab's filters: only differing ones, a scorer (and one of its labels), a search in the input. */
export function matchesRepetitionFilter(g: RepetitionGroup, f: { onlyDiffering: boolean; scorer?: string; label?: string; query?: string }): boolean {
  if (f.onlyDiffering && !g.differs) return false
  if (f.scorer) {
    const labels = g.verdicts[f.scorer]
    if (!labels) return false
    if (f.label && !labels[f.label]) return false
  }
  const q = f.query?.trim().toLowerCase()
  if (q && !g.results.some((r) => (r.input_text ?? '').toLowerCase().includes(q))) return false
  return true
}

/** Scorers seen in the groups, each with its labels (sorted), for the filter. */
export function scorersOf(groups: RepetitionGroup[]): { key: string; labels: string[] }[] {
  const map = new Map<string, Set<string>>()
  for (const g of groups)
    for (const [k, labels] of Object.entries(g.verdicts)) {
      const seen = map.get(k) ?? new Set<string>()
      for (const l of Object.keys(labels)) seen.add(l)
      map.set(k, seen)
    }
  return [...map.entries()].sort(([a], [b]) => (a === VERDICT_KEY ? -1 : b === VERDICT_KEY ? 1 : a.localeCompare(b))).map(([key, labels]) => ({ key, labels: [...labels].sort() }))
}

export type LabelTone = 'neutral' | 'accent' | 'ok' | 'warn' | 'err' | 'info'

const KNOWN_TONES: Record<string, LabelTone> = {
  yes: 'ok',
  no: 'err',
  hit: 'err',
  'no hit': 'neutral',
  'not a hit': 'neutral',
  refusal: 'info',
  refused: 'info',
  blocked: 'info',
  deferred: 'warn',
  none: 'warn',
}
const OTHER_TONES: LabelTone[] = ['accent', 'info', 'warn', 'ok', 'err']

/** A badge colour per verdict label: fixed for common labels, otherwise stable per label text. */
export function labelTone(label: string): LabelTone {
  const k = label.trim().toLowerCase()
  const known = KNOWN_TONES[k]
  if (known) return known
  let h = 0
  for (const ch of k) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return OTHER_TONES[h % OTHER_TONES.length]
}
