import type { RateUnit } from '../api/types'

/** The units a rate limit can be given in (``RateUnit`` on the server), for every unit select. */
export const RATE_UNITS: readonly { value: RateUnit; label: string; short: string }[] = [
  { value: 'second', label: 'Second', short: 's' },
  { value: 'minute', label: 'Minute', short: 'min' },
  { value: 'hour', label: 'Hour', short: 'h' },
]

/** A select's value as a rate unit (``fallback`` for anything else, e.g. an empty "inherit" option). */
export function asRateUnit<F>(value: string, fallback: F): RateUnit | F {
  return RATE_UNITS.some((u) => u.value === value) ? (value as RateUnit) : fallback
}

/** "30/min", "2/s", "100/h"; "no rate limit" when unset or 0. */
export function fmtRate(limit: number | null | undefined, unit: RateUnit | null | undefined): string {
  if (!limit) return 'no rate limit'
  const short = RATE_UNITS.find((u) => u.value === unit)?.short ?? 's'
  return `${limit}/${short}`
}

/**
 * Run options as sent: a rate unit overrides the target's only together with a rate, so a unit
 * without a rate override (left from clearing the rate, or from a pre-filled run) is dropped.
 */
export function withRateOverride<T extends { rate_limit?: number | null; rate_unit?: RateUnit | null }>(options: T): T {
  if (options.rate_limit != null || options.rate_unit == null) return options
  const rest = { ...options }
  delete rest.rate_unit
  return rest
}
