import { useCallback, useState } from 'react'
import { STORAGE_KEYS } from './storageKeys'

/** The stored bypass chain (ids, in order); anything unreadable is no chain. */
export function parseChatBypasses(raw: string | null): string[] {
  if (!raw) return []
  try {
    const v: unknown = JSON.parse(raw)
    return Array.isArray(v) ? v.filter((id): id is string => typeof id === 'string' && id !== '') : []
  } catch {
    return []
  }
}

function read(): string[] {
  try {
    return parseChatBypasses(localStorage.getItem(STORAGE_KEYS.chatBypasses))
  } catch {
    return []
  }
}

/**
 * The bypass chain of the manual chat. Kept in the browser until the user removes it: were it lost on a
 * reload or in a new conversation, the next message would go out in plain text unnoticed.
 */
export function useChatBypasses(): [string[], (chain: string[]) => void] {
  const [value, setValue] = useState(read)
  const update = useCallback((chain: string[]) => {
    setValue(chain)
    try {
      localStorage.setItem(STORAGE_KEYS.chatBypasses, JSON.stringify(chain))
    } catch {
      /* storage unavailable: this page only */
    }
  }, [])
  return [value, update]
}
