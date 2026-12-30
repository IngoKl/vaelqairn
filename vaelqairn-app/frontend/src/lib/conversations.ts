/** Results as conversations: which belong together, in which order, and what to call them. Pure. */
import type { Result } from '../api/types'
import { testLabels } from './testLabel'
import { humanize, truncate } from './utils'

/** All turns of one conversation with the target (results sharing a ``conversation_key``), in turn order. */
export interface Conversation {
  key: string
  turns: Result[]
  /** What the conversation tests, from the module's ``*_label`` fields (template, objective, question, …). */
  label: string
  /** Prompt, repetition and variables. */
  detail: string
}

export function conversationLabel(first: Result): string {
  const labels = testLabels(first.extra).slice(0, 3)
  if (labels.length) return labels.join(' · ')
  if (first.prompt_index != null) return `Prompt ${first.prompt_index + 1}`
  return truncate(first.input_text, 60) || 'Conversation'
}

/**
 * The attack loop or repetition a result belongs to (``extra.thread``):
 * steps that belong together but were sent as *separate* conversations. Not a conversation: module
 * summaries use it (Adaptive Jailbreak's rounds); the Conversations tab does not.
 */
export function threadOf(r: Result): string | null {
  const extra = r.extra ?? {}
  return typeof extra.thread === 'string' && extra.thread ? extra.thread : null
}

/** The results of one thread, in the order they were sent. */
export function threadResults(results: Result[], thread: string): Result[] {
  return results.filter((r) => threadOf(r) === thread).sort((a, b) => a.seq - b.seq || a.id - b.id)
}

/** The order of a conversation's turns. */
export const byTurn = (a: Result, b: Result) => a.turn_index - b.turn_index || a.seq - b.seq

/** Group results into conversations (a result without a conversation key is its own), in run order. */
export function groupConversations(results: Result[]): Conversation[] {
  const map = new Map<string, Result[]>()
  for (const r of results) {
    const key = r.conversation_key ?? `result:${r.id}`
    const turns = map.get(key)
    if (turns) turns.push(r)
    else map.set(key, [r])
  }
  return [...map.entries()].map(([key, turns]) => {
    turns.sort(byTurn)
    const first = turns[0]
    const detail = [
      first.prompt_index != null ? `Prompt ${first.prompt_index + 1}` : null,
      `Rep ${first.repetition + 1}`,
      ...Object.entries(first.variables ?? {}).map(([k, v]) => `${k}=${v}`),
    ]
    return { key, turns, label: conversationLabel(first), detail: detail.filter(Boolean).join(' · ') }
  })
}

/** A short marker for what a turn does in the module's script (``role``, ``step`` and ``scope``, ``iteration``, …). */
export function turnTag(r: Result): string | null {
  const extra = r.extra ?? {}
  const word = (v: unknown) => (typeof v === 'string' && v ? humanize(v) : null)
  for (const k of ['role', 'step', 'phase']) {
    const v = word(extra[k])
    if (v) {
      const scope = word(extra.scope)
      return scope && scope !== v ? `${v} · ${scope}` : v
    }
  }
  const scope = word(extra.scope)
  if (scope) return scope
  if (extra.baseline === true) return 'Baseline'
  if (typeof extra.iteration === 'number') return extra.iteration < 0 ? 'Baseline' : `Iteration ${extra.iteration + 1}`
  return null
}
