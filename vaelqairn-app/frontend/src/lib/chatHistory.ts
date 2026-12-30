/**
 * Shell-style recall of the messages sent in a chat: Up in the message box steps back through them,
 * Down steps forward again and finally clears the box. It acts only on an empty box or one that still
 * holds the recalled message unchanged, so text being typed is never replaced.
 */
export interface Recall {
  /** Index into the history of the message shown; ``null`` when none is (the box was cleared). */
  cursor: number | null
  text: string
}

/**
 * The next recall step, or ``null`` to leave the box (and the key) alone. ``cursor`` is the index the
 * previous step returned, ``null`` when not recalling.
 */
export function recallMessage(history: readonly string[], cursor: number | null, current: string, direction: 'previous' | 'next'): Recall | null {
  const recalling = cursor !== null && cursor < history.length && history[cursor] === current
  if (!recalling) {
    if (current.trim() || direction === 'next' || !history.length) return null
    return { cursor: history.length - 1, text: history[history.length - 1] }
  }
  if (direction === 'previous') return cursor > 0 ? { cursor: cursor - 1, text: history[cursor - 1] } : null
  return cursor < history.length - 1 ? { cursor: cursor + 1, text: history[cursor + 1] } : { cursor: null, text: '' }
}

/**
 * How many exchanges a conversation holds once the one just stopped is saved, with ``shown`` on screen and
 * ``earlier`` awaited from a Stop before it: that one comes first and is not the one to wait for.
 */
export function awaitedCount(earlier: number | undefined, shown: number): number {
  return Math.max(earlier ?? 0, shown) + 1
}
