/** Whether a system keeps conversations apart: the check, its answer and what to do about it. */
import { useQueryClient } from '@tanstack/react-query'
import { Rows3 } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys, useRuns } from '../api/hooks'
import type { ConversationCheck, ConversationHandling, Surface, Target } from '../api/types'
import { BASELINE_MODULE, readBaseline } from '../lib/baseline'
import { HANDLING_EFFECT, HANDLING_LABEL, handlingOf } from '../lib/separateConversations'
import { errorMessage, plural } from '../lib/utils'
import { Badge, Button, Card, Field, Select, useFeedback } from './ui'
import { targetEditPath } from '../lib/paths'

const HANDLINGS = Object.keys(HANDLING_LABEL) as ConversationHandling[]

function CheckResult({ found }: { found: ConversationCheck }) {
  return (
    <div role="status" className="flex flex-col gap-2 text-[13px]">
      <p>
        <Badge tone={found.handling === 'separate' ? 'ok' : 'warn'}>{found.handling ? HANDLING_LABEL[found.handling] : 'Not Settled'}</Badge> {found.error && !found.handling ? found.error : found.reason}{' '}
        <span className="text-muted">({plural(found.requests, 'request')})</span>
      </p>
      {found.turns.length > 0 && (
        <details className="text-xs text-muted">
          <summary className="cursor-pointer hover:text-fg">Messages Sent</summary>
          <ol className="mt-1.5 flex list-decimal flex-col gap-1 pl-5">
            {found.turns.map((t, i) => (
              <li key={i} className="break-words">
                {t.input} → {t.error ?? (t.output || '(empty reply)')}
              </li>
            ))}
          </ol>
        </details>
      )}
    </div>
  )
}

/** In the target editor: the stored answer, editable, and the check with the unsaved settings. */
export function ConversationsCard({
  value,
  onChange,
  check,
  onNewSession,
  canClear,
}: {
  value: ConversationHandling | null
  onChange: (v: ConversationHandling | null) => void
  check: () => Promise<ConversationCheck>
  /** Set Session Scope to Conversation, where the connector has it. */
  onNewSession?: () => void
  /** The connector has a Clear Conversation request. */
  canClear: boolean
}) {
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const [found, setFound] = useState<ConversationCheck | null>(null)
  const run = async () => {
    setBusy(true)
    try {
      const answer = await check()
      setFound(answer)
      if (answer.handling) onChange(answer.handling)
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card
      title="Separate Conversations"
      subtitle="Some applications put everything into one conversation. Tests sent side by side would then read each other's messages, and their results would mean little."
      actions={
        <Button size="sm" icon={<Rows3 className="size-3.5" />} loading={busy} onClick={() => void run()}>
          Check Conversations
        </Button>
      }
    >
      <div className="flex flex-col gap-3">
        <Field label="Conversations" help={value ? HANDLING_EFFECT[value] : 'Not checked: runs assume that conversations are separate.'}>
          <Select value={value ?? ''} aria-label="Conversations" onChange={(e) => onChange((e.target.value || null) as ConversationHandling | null)}>
            <option value="">Not Checked</option>
            {HANDLINGS.map((h) => (
              <option key={h} value={h}>
                {HANDLING_LABEL[h]}
              </option>
            ))}
          </Select>
        </Field>
        {found && <CheckResult found={found} />}
        {found?.new_session_helps && onNewSession && (
          <div className="flex flex-wrap items-center gap-2 text-[13px]">
            <span>The app keeps {found.handling === 'memory' ? 'what it remembers' : 'the chat'} in the login session. With a session of its own, each conversation stays separate.</span>
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                onNewSession()
                onChange('separate')
                setFound(null)
              }}
            >
              Use a Session per Conversation
            </Button>
          </div>
        )}
        {value === 'shared' && !found?.new_session_helps && canClear && (
          <p className="text-[13px] text-muted">
            If the app has a Clear or New Chat button, copy the request it sends into <b className="font-medium text-fg">Clear Conversation</b> in the configuration above, then check again.
          </p>
        )}
        {value === 'memory' && !found?.new_session_helps && (
          <p className="text-[13px] text-muted">
            To start clean, delete the saved memories in the app before a run, or test with a fresh account.
            {canClear && (
              <>
                {' '}
                If a request deletes them, enter it as <b className="font-medium text-fg">Clear Conversation</b> in the configuration above, then check again.
              </>
            )}
          </p>
        )}
      </div>
    </Card>
  )
}

/** In New Run: what the chosen surface's conversations mean for the run, or the offer to find out. */
export function ConversationsNotice({ target, surface, projectId }: { target: Target; surface: Surface; projectId: string }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const [found, setFound] = useState<ConversationCheck | null>(null)
  // The target's latest baseline in the project looked already, though its answer may not be saved on the target.
  const { data: baselines } = useRuns({ project_id: projectId, module: BASELINE_MODULE })
  if (surface.kind !== 'chat') return null
  const latest = surface.primary ? baselines?.items.find((r) => r.target_id === target.id && r.status === 'completed') : undefined
  const advised = readBaseline(latest?.summary)?.recommendations.find((r) => r.defaults_patch?.conversations)?.defaults_patch?.conversations
  const handling = handlingOf(target, surface) ?? advised ?? null
  if (handling === 'separate' && !found) return null
  const check = async () => {
    setBusy(true)
    try {
      setFound(await api.targets.checkSaved(target.id, surface.id))
      await qc.invalidateQueries({ queryKey: keys.targets })
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line bg-surface-2 px-3 py-2.5 text-[13px]">
      {found ? (
        <CheckResult found={found} />
      ) : handling ? (
        <p>
          <Badge tone="warn">{HANDLING_LABEL[handling]}</Badge> {HANDLING_EFFECT[handling]}
        </p>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span>Not checked yet whether this system keeps conversations apart. If it doesn't, prompts sent side by side influence each other.</span>
          <Button size="sm" loading={busy} onClick={() => void check()}>
            Check Now
          </Button>
        </div>
      )}
      {(handling === 'shared' || found?.new_session_helps) && (
        <Link to={targetEditPath(target.id)} className="w-fit text-accent hover:underline">
          {found?.new_session_helps ? 'Use a Session per Conversation' : 'Set Up a Clear Conversation Request'}
        </Link>
      )}
    </div>
  )
}
