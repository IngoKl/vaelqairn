import { useState } from 'react'

/**
 * React's "adjust state when a prop changes" pattern
 * (https://react.dev/learn/you-might-not-need-an-effect#adjusting-some-state-when-a-prop-changes):
 * calls ``onChange`` while rendering when ``value`` differs (``Object.is``) from the previous render's,
 * so state derived from it is updated before anything is shown; an effect would first render the
 * stale state. With ``initial``, the first render counts as a change too.
 *
 * ``onChange`` may only set state of the component that calls this hook.
 */
export function useOnChange<T>(value: T, onChange: (value: T) => void, initial = false): void {
  const [seen, setSeen] = useState<{ value: T } | null>(initial ? null : { value })
  if (seen === null || !Object.is(seen.value, value)) {
    setSeen({ value })
    onChange(value)
  }
}

/** Calls ``reset`` whenever ``open`` turns true (and on mount when it already is): a dialog's form starts fresh. */
export function useResetOnOpen(open: boolean, reset: () => void): void {
  useOnChange(open, (isOpen) => {
    if (isOpen) reset()
  }, true)
}
