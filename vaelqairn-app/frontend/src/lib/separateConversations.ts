/** Whether a system keeps conversations apart (``vaelqairn/conversations.py``). */
import type { ConversationHandling, Surface, Target } from '../api/types'

export const HANDLING_LABEL: Record<ConversationHandling, string> = {
  separate: 'Separate',
  one_at_a_time: 'One at a Time',
  shared: 'One Shared History',
  memory: 'Shared Memory',
}

/** What it means for runs. */
export const HANDLING_EFFECT: Record<ConversationHandling, string> = {
  separate: 'Runs and their prompts may be sent side by side.',
  one_at_a_time: 'Runs take turns and send one request at a time, conversation after conversation.',
  shared: 'Runs take turns and send one request at a time. Earlier messages still influence later replies unless the history is cleared in between.',
  memory: 'Runs and their prompts may be sent side by side. What the system saved in earlier conversations still influences later replies: clear its memory before a run.',
}

/** The stored answer for a surface: the primary's is in the target's defaults, another one's in its own. */
export function handlingOf(target: Pick<Target, 'defaults'>, surface: Pick<Surface, 'primary' | 'defaults'>): ConversationHandling | null {
  return surface.defaults?.conversations ?? (surface.primary ? target.defaults.conversations : null) ?? null
}

/** ``defaults`` with the answer set, or without it (null when nothing is left). */
export function withHandling<T extends { conversations?: ConversationHandling | null }>(defaults: T | null | undefined, value: ConversationHandling | null): T | null {
  const { conversations: _old, ...rest } = defaults ?? ({} as T)
  const out = (value ? { ...rest, conversations: value } : rest) as T
  return Object.values(out).some((v) => v != null) ? out : null
}
