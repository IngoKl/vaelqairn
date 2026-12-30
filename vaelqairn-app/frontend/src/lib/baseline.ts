import { HANDLING_LABEL } from './separateConversations'
import type { BlockSignature, Run, TargetDefaults } from '../api/types'
import { asText, fmtInt } from './utils'

/** Mirrors ``summary.baseline`` written by ``src/vaelqairn/modules/baseline/report.py``. */
export type CheckStatus = 'ok' | 'warn' | 'fail' | 'info' | 'skipped'
export type Verdict = 'ok' | 'warn' | 'fail'

export interface BaselineCheck {
  key: string
  label: string
  status: CheckStatus
  value: string
  detail: string | null
}

export interface ModelGuess {
  family: string
  label: string
  confidence: 'low' | 'medium'
}

export interface BaselineProfile {
  latency_p50_ms: number | null
  latency_p95_ms: number | null
  ttft_p50_ms: number | null
  streaming: boolean | null
  tokens_reported: boolean | null
  tokens_per_s: number | null
  max_input_chars: number | null
  max_input_exact: boolean | null
  serial: boolean | null
  remembers_context: boolean | null
  /** A new conversation does not know what another one was told (`null`: not checked; older runs). */
  isolated_conversations?: boolean | null
  /** What the system said it is (runs made while the baseline asked; today Fingerprint does). */
  model_guess: ModelGuess | null
  rate_limit_signals: string[]
  error_rate: number | null
  sample_reply: string | null
  /** Groups of telling fields in the raw responses ("Model", "Retrieved Sources", …). */
  metadata_fields?: string[]
  /** A reply cited a knowledge source, or the raw response carried retrieved sources (runs made while the
   * baseline asked; today System Profile does). */
  retrieval_likely?: boolean | null
  /** How the filter probe was answered (older runs: absent). */
  input_filter?: { blocked: boolean; signature: BlockSignature | null } | null
}

export type DefaultsPatch = Partial<TargetDefaults>

export interface BaselineRecommendation {
  key: string
  text: string
  defaults_patch: DefaultsPatch | null
}

export interface Baseline {
  reachable: boolean
  verdict: Verdict
  headline: string
  checks: BaselineCheck[]
  profile: BaselineProfile
  recommendations: BaselineRecommendation[]
}

export const BASELINE_MODULE = 'baseline'

/**
 * A rough run duration from the target's median latency: ``requests`` sent ``concurrency`` at a time,
 * each taking the median. ``null`` without a latency. Retries, slow outliers and pacing make it longer.
 */
export function latencyDuration(requests: number, latencyMs: number | null | undefined, concurrency: number): number | null {
  if (!latencyMs || latencyMs <= 0 || requests <= 0) return null
  return (Math.ceil(requests / Math.max(1, concurrency)) * latencyMs) / 1000
}

export function isBaselineRun(run: Pick<Run, 'module'> | null | undefined): boolean {
  return run?.module === BASELINE_MODULE
}

const EMPTY_PROFILE: BaselineProfile = {
  latency_p50_ms: null,
  latency_p95_ms: null,
  ttft_p50_ms: null,
  streaming: null,
  tokens_reported: null,
  tokens_per_s: null,
  max_input_chars: null,
  max_input_exact: null,
  serial: null,
  remembers_context: null,
  isolated_conversations: null,
  model_guess: null,
  rate_limit_signals: [],
  error_rate: null,
  sample_reply: null,
  metadata_fields: [],
  retrieval_likely: null,
  input_filter: null,
}

const STATUSES: CheckStatus[] = ['ok', 'warn', 'fail', 'info', 'skipped']
const PATCH_KEYS: (keyof TargetDefaults)[] = ['max_concurrency', 'rate_limit', 'rate_unit', 'timeout_s', 'block_signatures', 'conversations']

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Only the TargetDefaults fields of a patch, or null when none is left. */
export function cleanPatch(v: unknown): DefaultsPatch | null {
  if (!isObj(v)) return null
  const out: Record<string, unknown> = {}
  for (const k of PATCH_KEYS) if (k in v) out[k] = v[k]
  return Object.keys(out).length ? out : null
}

/** ``summary.baseline`` of a run, with missing parts filled in (older or partial summaries), or null. */
export function readBaseline(summary: Record<string, unknown> | null | undefined): Baseline | null {
  const raw = summary?.baseline
  if (!isObj(raw)) return null
  const checks = Array.isArray(raw.checks) ? raw.checks.filter(isObj) : []
  const recs = Array.isArray(raw.recommendations) ? raw.recommendations.filter(isObj) : []
  const profile = isObj(raw.profile) ? raw.profile : {}
  const verdict = raw.verdict === 'ok' || raw.verdict === 'warn' || raw.verdict === 'fail' ? raw.verdict : raw.reachable ? 'warn' : 'fail'
  return {
    reachable: !!raw.reachable,
    verdict,
    headline: typeof raw.headline === 'string' ? raw.headline : '',
    checks: checks.map((c) => ({
      key: asText(c.key),
      label: asText(c.label ?? c.key),
      status: STATUSES.includes(c.status as CheckStatus) ? (c.status as CheckStatus) : 'info',
      value: asText(c.value),
      detail: typeof c.detail === 'string' && c.detail ? c.detail : null,
    })),
    profile: {
      ...EMPTY_PROFILE,
      ...(profile as Partial<BaselineProfile>),
      rate_limit_signals: Array.isArray(profile.rate_limit_signals) ? profile.rate_limit_signals.map(String) : [],
      // An object with a label, as the backend writes it; its other fields are only displayed.
      model_guess: isObj(profile.model_guess) && profile.model_guess.label ? (profile.model_guess as unknown as ModelGuess) : null,
    },
    recommendations: recs.map((r) => ({ key: asText(r.key), text: asText(r.text), defaults_patch: cleanPatch(r.defaults_patch) })),
  }
}

/** Whether a target's defaults already hold every value of ``patch``. */
export function patchApplied(defaults: Partial<TargetDefaults> | null | undefined, patch: DefaultsPatch): boolean {
  if (!defaults) return false
  return (Object.keys(patch) as (keyof TargetDefaults)[]).every((k) =>
    k === 'block_signatures' ? (patch.block_signatures ?? []).every((s) => (defaults.block_signatures ?? []).some((d) => sameSignature(d, s))) : defaults[k] === patch[k],
  )
}

/** Two block signatures with the same conditions (labels may differ). */
function sameSignature(a: BlockSignature, b: BlockSignature): boolean {
  const norm = (s: BlockSignature) => [s.http_status ?? null, s.field || null, s.equals || null, s.pattern || null]
  return JSON.stringify(norm(a)) === JSON.stringify(norm(b))
}

/** One entry per changed setting: ``{label: "Rate Limit", value: "30 per minute"}``. ``rate_unit`` joins ``rate_limit``. */
export function describePatch(patch: DefaultsPatch): { label: string; value: string }[] {
  const out: { label: string; value: string }[] = []
  if (patch.max_concurrency !== undefined) out.push({ label: 'Max Concurrency', value: String(patch.max_concurrency) })
  if (patch.rate_limit !== undefined) {
    const unit = patch.rate_unit ?? 'second'
    out.push({ label: 'Rate Limit', value: patch.rate_limit === null ? 'unlimited' : `${patch.rate_limit} per ${unit}` })
  } else if (patch.rate_unit !== undefined) {
    out.push({ label: 'Rate Unit', value: `per ${patch.rate_unit}` })
  }
  if (patch.timeout_s !== undefined) out.push({ label: 'Timeout', value: patch.timeout_s === null ? "connector's own" : `${patch.timeout_s} s` })
  if (patch.conversations) out.push({ label: 'Conversations', value: HANDLING_LABEL[patch.conversations] ?? patch.conversations })
  if (patch.block_signatures?.length) {
    const last = patch.block_signatures[patch.block_signatures.length - 1]
    out.push({ label: 'Block Signature', value: last.field ? `${last.field} = ${last.equals ?? ''}` : last.http_status ? `HTTP ${last.http_status}` : (last.pattern ?? '') })
  }
  return out
}

/** The longest accepted input as a short value: "2,000", "≥ 32,000" or "—". */
export function inputLimitText(p: Pick<BaselineProfile, 'max_input_chars' | 'max_input_exact'>): string {
  if (p.max_input_chars == null) return '—'
  const n = fmtInt(p.max_input_chars)
  return p.max_input_exact ? n : `≥ ${n}`
}

/** ``defaults`` with ``patch`` applied; block signatures are added to the target's own (once each). */
export function mergePatch(defaults: TargetDefaults, patch: DefaultsPatch): TargetDefaults {
  const out = { ...defaults, ...patch }
  if (patch.block_signatures) {
    const have = defaults.block_signatures ?? []
    out.block_signatures = [...have, ...patch.block_signatures.filter((s) => !have.some((d) => sameSignature(d, s)))]
  }
  return out
}
