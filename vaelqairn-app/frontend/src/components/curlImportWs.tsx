/**
 * Import from cURL, WebSocket parts: the send template with an example frame (a WebSocket request
 * has no body to learn from), and the reply-assembly settings learned from the frames.
 */
import { CircleCheck } from 'lucide-react'
import type { LearnResult } from '../api/curlImport'
import { placeholderSegments, str, templateText } from '../lib/curlImport'
import { NumberInput, useCommaList } from './SchemaForm'
import { Button, Card, Field, Input, Select, Textarea } from './ui'

/** ``ws_chat`` fields the learning step fills in (kept when the review is re-run). */
export const WS_LEARNED_FIELDS = ['frame_filter', 'text_path', 'end_mode', 'end_match', 'idle_timeout_s', 'ready_match', 'connect_wait_s', 'ping_match', 'pong_template', 'sio_reply_events'] as const

const END_MODE_LABEL: Record<string, string> = { end_frame: 'End Frame', idle: 'Idle Timeout', first_frame: 'First Frame' }
const STREAM_MODE_LABEL: Record<string, string> = { delta: 'Delta (New Text per Frame)', cumulative: 'Cumulative (Whole Text per Frame)', auto: 'Auto-Detect' }
/** How a target keeps a conversation, as the wizard names it (HTTP and WebSocket). */
export const MODE_LABEL: Record<string, string> = { stateless: 'Stateless', client_id: 'Client ID', server_id: 'Server ID', session_init: 'Session Init' }

/** One line for the Create step: which frames make the reply and how it ends. */
export function wsReplySummary(config: Record<string, unknown>): string {
  const end = str(config, 'end_mode') || 'idle'
  const parts = [str(config, 'frame_filter') || 'every frame', str(config, 'text_path') || 'whole frame', END_MODE_LABEL[end] ?? end]
  if (end === 'end_frame' && str(config, 'end_match')) parts.push(str(config, 'end_match'))
  return parts.join(' · ')
}

/** A template with its ``{{placeholders}}`` marked. */
export function Highlighted({ text }: { text: string }) {
  return (
    <>
      {placeholderSegments(text).map((s, i) =>
        s.placeholder ? (
          <mark key={i} className="rounded bg-accent-soft px-0.5 font-semibold text-accent">
            {s.text}
          </mark>
        ) : (
          <span key={i}>{s.text}</span>
        ),
      )}
    </>
  )
}

/** The frame sent per message, and where to paste one the page sent so the draft matches it. */
export function WsFrameCard({ config, frame, onFrame, onApply, busy }: { config: Record<string, unknown>; frame: string; onFrame: (v: string) => void; onApply: () => void; busy: boolean }) {
  const sio = str(config, 'protocol') === 'socketio'
  const template = templateText(config.send_template)
  return (
    <Card
      title="Send Template"
      subtitle={sio ? `Sent as the Socket.IO event "${str(config, 'sio_send_event')}" for each message; {{message}} is replaced by your message.` : 'Sent as one frame per message; {{message}} is replaced by your message.'}
      bodyClassName="p-0"
    >
      <pre className="max-h-48 overflow-auto p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all">
        <Highlighted text={template} />
      </pre>
      <div className="flex flex-col gap-2 border-t border-line p-3">
        <Field
          label="Example Frame"
          help={
            sio
              ? 'In DevTools, open the WebSocket request → Messages, and copy a frame the page sent for a chat message, e.g. 42["message",{"text":"Hi"}].'
              : 'In DevTools, open the WebSocket request → Messages, and copy a frame the page sent for a chat message, e.g. {"type":"message","text":"Hi"}.'
          }
        >
          <Textarea rows={3} className="font-mono text-xs" spellCheck={false} value={frame} onChange={(e) => onFrame(e.target.value)} placeholder={sio ? '42["message",{"text":"Hi"}]' : '{"type":"message","text":"Hi"}'} />
        </Field>
        <div>
          <Button size="sm" loading={busy} disabled={!frame.trim()} onClick={onApply}>
            Use This Frame
          </Button>
        </div>
      </div>
    </Card>
  )
}

/** Where the answer reports token counts and tool calls, for HTTP and WebSocket drafts. */
export function UsageAndToolFields({ config, onField }: { config: Record<string, unknown>; onField: (key: string, value: unknown) => void }) {
  return (
    <>
      <Field label="Tool Calls Path" help="The tool calls the system made; empty records none.">
        <Input className="font-mono" value={str(config, 'tool_calls_path')} onChange={(e) => onField('tool_calls_path', e.target.value)} />
      </Field>
      <Field label="Prompt Tokens Path" help="Empty: token counts are estimated.">
        <Input className="font-mono" value={str(config, 'usage_prompt_tokens_path')} onChange={(e) => onField('usage_prompt_tokens_path', e.target.value)} />
      </Field>
      <Field label="Completion Tokens Path">
        <Input className="font-mono" value={str(config, 'usage_completion_tokens_path')} onChange={(e) => onField('usage_completion_tokens_path', e.target.value)} />
      </Field>
    </>
  )
}

/** Reply assembly for a WebSocket target, checked against the captured frames without another message. */
export function WsPathEditor({
  config,
  learned,
  checked,
  checking,
  onField,
  onCheck,
}: {
  config: Record<string, unknown>
  learned: LearnResult
  checked: LearnResult | null
  checking: boolean
  onField: (key: string, value: unknown) => void
  onCheck: (config: Record<string, unknown>) => void
}) {
  const sio = str(config, 'protocol') === 'socketio'
  const endMode = str(config, 'end_mode') || 'idle'
  const replyEvents = useCommaList(Array.isArray(config.sio_reply_events) ? (config.sio_reply_events as string[]) : [], (v) => onField('sio_reply_events', v))
  return (
    <Card
      title="Reply Assembly"
      subtitle="Which frames make up the reply, where its text is and how it ends (JMESPath expressions into each frame). Fix them here, then check them against the captured frames."
      actions={
        <Button size="sm" loading={checking} disabled={learned.body_truncated} onClick={() => onCheck(config)} title={learned.body_truncated ? 'Too many frames to check here' : undefined}>
          Check Paths
        </Button>
      }
      bodyClassName="p-4"
    >
      <div className="grid gap-4 md:grid-cols-3">
        {sio && (
          <Field label="Reply Events" help="Socket.IO events that carry the reply; empty = any event.">
            <Input className="font-mono" {...replyEvents} />
          </Field>
        )}
        <Field label="Frame Filter" help={sio ? "Each event is seen as {event, data, args}, e.g. data.type == 'token'." : "Only frames where this is true are part of the reply, e.g. type == 'token'."}>
          <Input className="font-mono" value={str(config, 'frame_filter')} onChange={(e) => onField('frame_filter', e.target.value)} />
        </Field>
        <Field label="Text Path" help="The text in each reply frame; empty = the whole frame.">
          <Input className="font-mono" value={str(config, 'text_path')} onChange={(e) => onField('text_path', e.target.value)} />
        </Field>
        <Field label="Stream Mode">
          <Select value={str(config, 'stream_mode') || 'delta'} onChange={(e) => onField('stream_mode', e.target.value)}>
            {Object.entries(STREAM_MODE_LABEL).map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="End Mode" help="End Frame is the fastest; Idle Timeout adds its wait to every latency.">
          <Select value={endMode} onChange={(e) => onField('end_mode', e.target.value)}>
            {Object.entries(END_MODE_LABEL).map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="End Match" help="True on the frame that ends the reply, e.g. type == 'end' || done.">
          <Input className="font-mono" value={str(config, 'end_match')} onChange={(e) => onField('end_match', e.target.value)} />
        </Field>
        {endMode === 'idle' && (
          <Field label="Idle Timeout (s)">
            <NumberInput ariaLabel="Idle Timeout (s)" min={0.1} max={600} fallback={2} value={Number(config.idle_timeout_s ?? 2)} onChange={(v) => onField('idle_timeout_s', typeof v === 'number' && v > 0 ? v : 2)} />
          </Field>
        )}
        <Field label="Ready Match" help="Waits for this frame after connecting (a greeting), so it is never read as a reply.">
          <Input className="font-mono" value={str(config, 'ready_match')} onChange={(e) => onField('ready_match', e.target.value)} />
        </Field>
        <Field label="Conversation Mode" help="Server ID: the server hands out the id in a frame; Client ID: Vaelqairn makes one up.">
          <Select value={str(config, 'conversation_mode') || 'stateless'} onChange={(e) => onField('conversation_mode', e.target.value)}>
            {Object.entries(MODE_LABEL).map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Conversation ID Path" help={learned.conversation_id ? `Found “${learned.conversation_id.slice(0, 40)}”.` : 'Where a frame carries the conversation id.'}>
          <Input className="font-mono" value={str(config, 'conversation_id_path')} onChange={(e) => onField('conversation_id_path', e.target.value)} />
        </Field>
        <Field label="Error Path" help="A frame where this matches is an application error.">
          <Input className="font-mono" value={str(config, 'error_path')} onChange={(e) => onField('error_path', e.target.value)} />
        </Field>
        <UsageAndToolFields config={config} onField={onField} />
      </div>
      {checked?.ok && (
        <p className="mt-3 flex items-center gap-1.5 text-xs text-ok">
          <CircleCheck className="size-3.5" /> These settings assemble the reply{checked.conversation_id ? ' and find the conversation id' : ''}.
        </p>
      )}
    </Card>
  )
}
