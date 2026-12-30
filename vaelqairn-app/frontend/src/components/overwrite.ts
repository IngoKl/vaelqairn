import { ApiError } from '../api/client'
import { useFeedback } from './ui'

/**
 * Saves with the ``updated_at`` the editor loaded. When the server refuses it as stale (409: saved in
 * another tab, or added to from a chat or a result), asks whether to keep editing, load the newer
 * version or save over it. ``send`` gets no ``updated_at`` for the last. Resolves to what was saved, or
 * ``null`` when nothing was.
 */
export function useStaleSave() {
  const { confirm } = useFeedback()
  return async <T>(send: (expected: string | undefined) => Promise<T>, expected: string | undefined, { what, loadNewer }: { what: string; loadNewer: () => Promise<void> }): Promise<T | null> => {
    try {
      return await send(expected)
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 409) throw e
      const overwrite = await confirm({
        title: 'Replace the Newer Version?',
        body: `This ${what} was changed after you opened it (in another tab, or from a chat or a result). Saving replaces those changes with what you have here. Loading the newer version discards what you typed.`,
        confirmLabel: 'Save Anyway',
        cancelLabel: 'Keep Editing',
        other: { label: 'Load Newer Version', run: () => void loadNewer() },
        danger: true,
      })
      return overwrite ? send(undefined) : null
    }
  }
}
