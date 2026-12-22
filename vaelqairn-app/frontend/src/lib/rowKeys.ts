import { useState } from 'react'

/**
 * Stable React keys for the rows of an editable list whose items have no id of their own. Index keys
 * would hand a removed row's component state (a half-typed JSON field, an expanded section) to the row
 * that moves up into its place.
 */
export interface RowKeys {
  keys: number[]
  next: number
}

/** Keys for ``length`` rows: new rows (appended) get fresh keys, rows gone from the end lose theirs. */
export function fitRowKeys(s: RowKeys, length: number): RowKeys {
  if (s.keys.length === length) return s
  if (s.keys.length > length) return { keys: s.keys.slice(0, length), next: s.next }
  const added = Array.from({ length: length - s.keys.length }, (_, i) => s.next + i)
  return { keys: [...s.keys, ...added], next: s.next + added.length }
}

/** The keys after removing the row at ``index`` (the rows below keep theirs). */
export function removeRowKey(s: RowKeys, index: number): RowKeys {
  return { keys: s.keys.filter((_, i) => i !== index), next: s.next }
}

/**
 * Keys for a list of ``length`` rows. Call ``remove(i)`` together with removing row ``i`` from the list;
 * rows added at the end get keys of their own automatically.
 */
export function useRowKeys(length: number): { keys: number[]; remove: (index: number) => void } {
  const [state, setState] = useState<RowKeys>(() => fitRowKeys({ keys: [], next: 0 }, length))
  // Adjusted while rendering (React's pattern for state that follows a prop), so keys and rows never differ.
  const fitted = fitRowKeys(state, length)
  if (fitted !== state) setState(fitted)
  return { keys: fitted.keys, remove: (index) => setState((s) => removeRowKey(s, index)) }
}
