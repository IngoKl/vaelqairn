import type { Result } from '../api/types'

/** The labels that say most about what a result tests, in this order; a module's other labels follow.
 * The server names the rows of Compare the same way (``api/compare.py``). */
const LABEL_ORDER = ['template_label', 'objective_label', 'question_label', 'item_label', 'probe_label', 'group_label']
const NOT_A_TEST = new Set(['verdict_label', 'thread_label'])

/** The labels a module recorded for what a result tests (a technique, an objective, a case), each once. */
export function testLabels(extra: Result['extra'] | null | undefined): string[] {
  const fields = Object.keys(extra ?? {}).filter((k) => k.endsWith('_label') && !NOT_A_TEST.has(k) && !LABEL_ORDER.includes(k))
  const values = [...LABEL_ORDER, ...fields].map((k) => extra?.[k])
  return [...new Set(values.filter((v): v is string => typeof v === 'string' && v !== ''))]
}

/** What a result tests in words, with its bypass and carrier; empty when its module recorded no label. */
export function testLabel(extra: Result['extra'] | null | undefined): string {
  const how = [extra?.bypass_name || extra?.bypass, extra?.carrier].filter((v): v is string => typeof v === 'string' && v !== '' && v.toLowerCase() !== 'none')
  return [...new Set([...testLabels(extra), ...how])].slice(0, 4).join(' · ')
}
