import type { UsageCost } from '../api/types'
import { fmtInt } from './utils'

/** "€ 1,234.50"; small amounts keep four decimals, so that a cheap run does not read as free. The same as
 * ``money`` in ``costs.py``, which the report uses. */
export function fmtMoney(amount: number, currency = ''): string {
  let text: string
  if (amount > 0 && amount < 0.0001) text = '<0.0001'
  else if (amount > 0 && amount < 1) text = amount.toFixed(4).replace(/0{1,2}$/, '')
  else text = amount.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
  return currency ? `${currency} ${text}` : text
}

/** "without the tokens that have no price (2 targets)", or nothing. A target priced on one side only is partly in the sum. */
export function unpricedNote(cost: UsageCost): string {
  const n = cost.unpriced_targets
  return n ? `without the tokens that have no price (${fmtInt(n)} ${n === 1 ? 'target' : 'targets'})` : ''
}

/** A cost in one cell: "~" when estimated, a note in words when a part or all of it has no price. */
export function fmtCost(cost: UsageCost, currency: string): string {
  if (cost.amount === null) return cost.unpriced_targets ? 'No Price' : '—'
  return `${cost.estimated ? '~' : ''}${fmtMoney(cost.amount, currency)}${cost.unpriced_targets ? '+' : ''}`
}

/** "25.00 / 100.00": input and output price per 1 million tokens. */
export function fmtPrice(price: (number | null)[]): string {
  return price.map((p) => (p === null ? 'no price' : fmtMoney(p))).join(' / ')
}
