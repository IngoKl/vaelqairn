/** What a chat taught about the system, to accept or dismiss while chatting. */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, GraduationCap, X } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan, keys } from '../api/hooks'
import type { KnowledgeEntry } from '../api/types'
import { kindLabel } from '../lib/knowledge'
import { projectPath } from '../lib/paths'
import { errorMessage, isolate } from '../lib/utils'
import { Badge, Button, useFeedback } from './ui'

/** A bar under the chat's header: how much was learned; open, the entries. ``exchanges``: how many messages are saved. */
export function ChatLearnedBar({ runId, projectId, exchanges }: { runId: string; projectId: string; exchanges: number }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [open, setOpen] = useState(false)
  // Asked again after each exchange, and while the model reads a reply.
  const { data } = useQuery({
    queryKey: [...keys.chatLearned(runId), exchanges],
    queryFn: () => api.chat.learned(runId),
    enabled: exchanges > 0,
    placeholderData: (before) => before,
    refetchInterval: (q) => (q.state.data?.reading ? 1500 : false),
  })
  if (!data?.enabled && !data?.entries.length) return null
  const waiting = data.entries.filter((e) => e.status === 'suggested').length
  const decide = async (e: KnowledgeEntry, status: 'confirmed' | 'dismissed') => {
    try {
      await api.knowledge.patch(e.id, { status })
      invalidateAfterRescan(qc, projectId)
    } catch (err) {
      toast(`Could not update the entry: ${errorMessage(err)}`, 'err')
    }
  }
  const reader = data.model ? `${data.model} reads each reply (one more request per message)` : 'Without a default judge model in Settings, only blocked messages, bypasses and tool calls are read'
  return (
    <div className="border-b border-line bg-surface-2/60 px-5 py-1.5 text-xs">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <button type="button" aria-expanded={open} disabled={!data.entries.length} onClick={() => setOpen(!open)} className="inline-flex items-center gap-1.5 rounded font-medium enabled:hover:text-accent focus-visible:outline-2 focus-visible:outline-accent">
          <GraduationCap aria-hidden="true" className="size-3.5" />
          Learned from This Chat: {data.entries.length}
        </button>
        {waiting > 0 && <Badge tone="warn">{waiting} to Review</Badge>}
        <span className="text-muted" role="status">{data.reading ? 'Reading the last reply…' : data.enabled ? `${reader}.` : 'Learn from Chats is off in this project.'}</span>
      </div>
      {open && data.entries.length > 0 && (
        <ul className="mt-1.5 max-h-56 divide-y divide-line overflow-y-auto rounded-md border border-line bg-surface">
          {data.entries.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center gap-2 px-3 py-1.5">
              <Badge>{kindLabel(e.kind)}</Badge>
              <span className="min-w-0 flex-1 basis-48 break-words">
                <span className="font-medium">{e.label}</span> <span className="text-muted">{e.values.slice(0, 3).join(' · ').slice(0, 200)}</span>
              </span>
              {e.status === 'suggested' ? (
                <>
                  <Button size="sm" icon={<Check className="size-3.5" />} aria-label={`Accept ${isolate(e.label)}`} onClick={() => void decide(e, 'confirmed')}>
                    Accept
                  </Button>
                  <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} aria-label={`Dismiss ${isolate(e.label)}`} onClick={() => void decide(e, 'dismissed')}>
                    Dismiss
                  </Button>
                </>
              ) : (
                <Link to={projectPath(projectId, 'knowledge')} className="text-muted underline decoration-dotted hover:text-fg">
                  In Knowledge
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
