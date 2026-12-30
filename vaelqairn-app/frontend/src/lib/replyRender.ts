import { useCallback, useState } from 'react'
import { STORAGE_KEYS } from './storageKeys'

/** How the manual chat shows target replies. A per-viewer convenience kept in localStorage. */
export interface ReplyRender {
  /** Render replies as markdown (as a chat front end would) instead of plain text. */
  markdown: boolean
  /** Fetch remote images in rendered replies. Off by default: loading one contacts the host it names. */
  images: boolean
}

export const DEFAULT_REPLY_RENDER: ReplyRender = { markdown: true, images: false }

export function parseReplyRender(raw: string | null): ReplyRender {
  if (!raw) return DEFAULT_REPLY_RENDER
  try {
    const v = JSON.parse(raw) as Partial<ReplyRender>
    return {
      markdown: typeof v.markdown === 'boolean' ? v.markdown : DEFAULT_REPLY_RENDER.markdown,
      images: typeof v.images === 'boolean' ? v.images : DEFAULT_REPLY_RENDER.images,
    }
  } catch {
    return DEFAULT_REPLY_RENDER
  }
}

function read(): ReplyRender {
  try {
    return parseReplyRender(localStorage.getItem(STORAGE_KEYS.replyRender))
  } catch {
    return DEFAULT_REPLY_RENDER
  }
}

export function useReplyRender(): [ReplyRender, (patch: Partial<ReplyRender>) => void] {
  const [value, setValue] = useState(read)
  const update = useCallback((patch: Partial<ReplyRender>) => {
    setValue((prev) => {
      const next = { ...prev, ...patch }
      try {
        localStorage.setItem(STORAGE_KEYS.replyRender, JSON.stringify(next))
      } catch {
        /* storage unavailable: this page only */
      }
      return next
    })
  }, [])
  return [value, update]
}
