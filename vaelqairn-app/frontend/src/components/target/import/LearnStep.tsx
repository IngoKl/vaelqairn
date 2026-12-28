import { CircleCheck, CircleX, Send, X } from 'lucide-react'
import type { ReactNode } from 'react'
import type { LearnResult } from '../../../api/targetImport'
import { str } from '../../../lib/targetConfig'
import { fmtElapsed, fmtMs } from '../../../lib/utils'
import { JsonViewer, TextBlock } from '../../JsonViewer'
import { NumberInput } from '../../SchemaForm'
import { Badge, Button, Card, ErrorBox, Field, Input, Select, Spinner } from '../../ui'
import { continuesDifferently, ID_FORMAT_LABEL, Warnings } from './shared'
import { MODE_LABEL, UsageAndToolFields, WsPathEditor } from './websocket'

const FORMAT_LABEL: Record<string, string> = { json: 'JSON', sse: 'SSE Stream', ndjson: 'NDJSON Stream', text: 'Plain Text', empty: 'Empty', ws: 'WebSocket Frames' }
const STREAM_MODE_LABEL: Record<string, string> = { delta: 'Delta (New Text per Event)', cumulative: 'Cumulative (Whole Text per Event)', auto: 'Auto-Detect' }

export function LearnStep(props: {
  connectorType: string
  config: Record<string, unknown>
  message: string
  onMessage: (v: string) => void
  timeoutS: number
  onTimeout: (v: number) => void
  learning: boolean
  elapsedS: number | null
  learned: LearnResult | null
  /** ``learned`` comes from the recorded answer; nothing was sent. */
  fromRecording: boolean
  /** Why a recording had nothing to learn from. */
  recordedNote: string | null
  checked: LearnResult | null
  checking: boolean
  error: unknown
  onSend: () => void
  onCancel: () => void
  onField: (key: string, value: unknown) => void
  onCheck: (config: Record<string, unknown>) => void
}) {
  const { connectorType, config, learned, checked, learning, fromRecording } = props
  const shown = checked ?? learned
  return (
    <div className="flex flex-col gap-4">
      {props.recordedNote && !learned && <Warnings items={[props.recordedNote]} tone="info" />}
      <p className="text-[13px] text-muted">
        {fromRecording && learned?.ok
          ? 'The recorded answer shows where the reply is, so nothing had to be sent. A test message checks that the system also answers Vaelqairn, for example that the login still works.'
          : 'Vaelqairn sends one real message with this configuration and looks at the answer to find the reply and the conversation id. Slow systems can take minutes per reply.'}
        {continuesDifferently(config) && ' Later messages of a conversation are sent differently here, so two more go out in a second conversation to check that, too.'}
        {connectorType === 'ws_chat' && ' Over a WebSocket, it listens to every frame until the server has been quiet for a few seconds.'}
      </p>
      <div className="grid gap-3 md:grid-cols-[1fr_140px_auto] md:items-end">
        <Field label="Test Message">
          <Input value={props.message} onChange={(e) => props.onMessage(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && !learning && props.message.trim() && props.onSend()} />
        </Field>
        <Field label="Timeout (s)">
          <NumberInput ariaLabel="Timeout (s)" integer min={1} max={3600} fallback={180} value={props.timeoutS} onChange={(v) => props.onTimeout(typeof v === 'number' ? Math.max(1, v) : 180)} />
        </Field>
        {learning ? (
          <Button icon={<X className="size-3.5" />} onClick={props.onCancel}>
            Cancel
          </Button>
        ) : (
          <Button variant={fromRecording && learned?.ok ? 'secondary' : 'primary'} icon={<Send className="size-3.5" />} disabled={!props.message.trim()} onClick={props.onSend}>
            Send Test Message
          </Button>
        )}
      </div>
      {learning && (
        <div className="flex items-center gap-2 rounded-md border border-line bg-surface-2 px-3 py-2 text-[13px] text-muted" role="status">
          <Spinner /> Waiting for the reply… <span className="tabular">{fmtElapsed(props.elapsedS)}</span>
          <span className="text-faint">(timeout {props.timeoutS} s)</span>
        </div>
      )}
      <ErrorBox error={props.error} />
      {learned && !learning && (
        <>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {learned.ok ? (
              <Badge tone="ok">
                <CircleCheck className="size-3" /> Reply Found
              </Badge>
            ) : (
              <Badge tone="err">
                <CircleX className="size-3" /> No Reply
              </Badge>
            )}
            {learned.second_message && (
              <Badge tone={learned.second_message.ok ? 'ok' : 'err'}>
                {learned.second_message.ok ? <CircleCheck className="size-3" /> : <CircleX className="size-3" />} {learned.second_message.ok ? 'Second Message Answered' : 'Second Message Failed'}
              </Badge>
            )}
            {fromRecording && <Badge tone="info">From the Recording</Badge>}
            {learned.status != null && <Badge tone={learned.status < 400 ? 'neutral' : 'err'}>HTTP {learned.status}</Badge>}
            <Badge>{FORMAT_LABEL[learned.format] ?? learned.format}</Badge>
            {learned.streamed && <Badge tone="info">Streamed</Badge>}
            {learned.elapsed_ms != null && <Badge>Took {fmtMs(learned.elapsed_ms)}</Badge>}
          </div>
          {learned.error && (
            <div className="rounded-md border border-err/30 bg-err-soft px-3 py-2 text-[13px] text-err">
              <div className="whitespace-pre-wrap">{learned.error}</div>
              {learned.hint && <div className="mt-1 text-fg">{learned.hint}</div>}
            </div>
          )}
          {learned.second_message && !learned.second_message.ok && (
            <div className="rounded-md border border-err/30 bg-err-soft px-3 py-2 text-[13px] text-err">
              <div className="whitespace-pre-wrap">{learned.second_message.error || 'The second message of a conversation got no reply.'}</div>
              <div className="mt-1 text-fg">Single messages work, conversations don&apos;t yet. Check Next Message Request and Remember in the target editor.</div>
            </div>
          )}
          {learned.notes.length > 0 && <Warnings items={learned.notes} tone="info" />}
          {connectorType === 'http_chat' && learned.status != null && (
            <PathEditor config={config} learned={learned} checked={checked} checking={props.checking} onField={props.onField} onCheck={props.onCheck} />
          )}
          {connectorType === 'ws_chat' && learned.status != null && (
            <WsPathEditor config={config} learned={learned} checked={checked} checking={props.checking} onField={props.onField} onCheck={props.onCheck} />
          )}
          {shown?.reply_text != null && shown.reply_text !== '' && (
            <div>
              <div className="mb-1 text-xs font-medium text-muted">{checked ? 'Reply With These Paths' : 'Detected Reply'}</div>
              <TextBlock text={shown.reply_text} maxHeight={200} />
            </div>
          )}
          {checked && !checked.ok && <ErrorBox error={checked.error || 'These paths find no reply in the response.'} />}
          <ResponseDetails learned={learned} />
        </>
      )}
    </div>
  )
}

function PathEditor({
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
  const responseType = str(config, 'response_type') || 'json'
  const stream = responseType === 'sse' || responseType === 'ndjson'
  const candidates = learned.reply_candidates.filter((c) => c.path !== str(config, 'reply_path'))
  return (
    <Card
      title="Response Mapping"
      subtitle="JMESPath expressions into the response. Fix them here if the detection is wrong, then check them against the captured response."
      actions={
        <Button size="sm" loading={checking} disabled={learned.body_truncated} onClick={() => onCheck(config)} title={learned.body_truncated ? 'The response is too large to check here' : undefined}>
          Check Paths
        </Button>
      }
      bodyClassName="p-4"
    >
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Response Type">
          <Select value={responseType} onChange={(e) => onField('response_type', e.target.value)}>
            <option value="json">JSON</option>
            <option value="sse">SSE Stream</option>
            <option value="ndjson">NDJSON Stream</option>
            <option value="text">Plain Text</option>
          </Select>
        </Field>
        {responseType === 'json' && (
          <Field label="Reply Path" help="Where the reply text is, e.g. reply or choices[0].message.content.">
            <Input className="font-mono" value={str(config, 'reply_path')} onChange={(e) => onField('reply_path', e.target.value)} />
          </Field>
        )}
        {stream && (
          <Field label="Chunk Path" help="The text inside each stream event; empty = the raw event data.">
            <Input className="font-mono" value={str(config, 'chunk_path')} onChange={(e) => onField('chunk_path', e.target.value)} />
          </Field>
        )}
        {stream && (
          <Field label="Stream Mode" help="Cumulative: every event repeats the whole text so far, so only its new part is added.">
            <Select value={str(config, 'stream_mode') || 'delta'} onChange={(e) => onField('stream_mode', e.target.value)}>
              {Object.entries(STREAM_MODE_LABEL).map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Field label="Conversation Mode" help="Server ID: the server hands out the id; Client ID: Vaelqairn makes one up.">
          <Select value={str(config, 'conversation_mode') || 'stateless'} onChange={(e) => onField('conversation_mode', e.target.value)}>
            {Object.entries(MODE_LABEL).map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        {str(config, 'conversation_mode') === 'client_id' && (
          <Field label="Client ID Format" help="How Vaelqairn writes the conversation ids it makes up.">
            <Select value={str(config, 'client_id_format') || 'token'} onChange={(e) => onField('client_id_format', e.target.value)}>
              {Object.entries(ID_FORMAT_LABEL).map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Field label="Conversation ID Path" help={learned.conversation_id ? `Found “${learned.conversation_id.slice(0, 40)}”.` : 'Where the response carries the conversation id.'}>
          <Input className="font-mono" value={str(config, 'conversation_id_path')} onChange={(e) => onField('conversation_id_path', e.target.value)} />
        </Field>
        <Field label="Success Path" help="A false value here marks the exchange as an application error.">
          <Input className="font-mono" value={str(config, 'success_path')} onChange={(e) => onField('success_path', e.target.value)} />
        </Field>
        <Field label="Error Path">
          <Input className="font-mono" value={str(config, 'error_path')} onChange={(e) => onField('error_path', e.target.value)} />
        </Field>
        <Field label="Error Code Path">
          <Input className="font-mono" value={str(config, 'error_code_path')} onChange={(e) => onField('error_code_path', e.target.value)} />
        </Field>
        <UsageAndToolFields config={config} onField={onField} />
      </div>
      {learned.body_truncated && <p className="mt-3 text-xs text-muted">The captured response is too large to check paths against here. Pick or type a path, then use Test Connection in the target editor.</p>}
      {learned.error_shape && <p className="mt-3 text-xs text-muted">{learned.error_shape.hint}</p>}
      {checked?.ok && (
        <p className="mt-2 flex items-center gap-1.5 text-xs text-ok">
          <CircleCheck className="size-3.5" /> These paths find the reply{checked.conversation_id ? ' and the conversation id' : ''}.
        </p>
      )}
      {responseType === 'json' && candidates.length > 0 && (
        <div className="mt-3">
          <div className="mb-1 text-xs font-medium text-muted">Other Candidates</div>
          <ul className="flex flex-col gap-1">
            {candidates.slice(0, 5).map((c) => (
              <li key={c.path}>
                <button
                  type="button"
                  className="flex w-full min-w-0 items-baseline gap-2 rounded px-2 py-1 text-left text-xs hover:bg-surface-2"
                  onClick={() => {
                    onField('reply_path', c.path)
                    onCheck({ ...config, reply_path: c.path })
                  }}
                >
                  <code className="shrink-0 font-mono text-accent">{c.path}</code>
                  <span className="min-w-0 truncate text-muted">{c.preview}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  )
}

function Details({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="group rounded-md border border-line">
      <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-muted select-none hover:text-fg">{title}</summary>
      <div className="border-t border-line p-3">{children}</div>
    </details>
  )
}

function ResponseDetails({ learned }: { learned: LearnResult }) {
  return (
    <div className="flex flex-col gap-2">
      <Details title={`${learned.format === 'ws' ? 'Frames' : 'Response Body'}${learned.body_truncated ? ' (Truncated)' : ''}`}>
        {/* Plain text on purpose: a response is never rendered as HTML. */}
        <TextBlock text={learned.body} mono maxHeight={280} />
      </Details>
      {Object.keys(learned.headers).length > 0 && (
        <Details title="Response Headers">
          <JsonViewer value={learned.headers} maxHeight={220} />
        </Details>
      )}
      {learned.request && (
        <Details title="Request Sent">
          <JsonViewer value={learned.request} maxHeight={220} />
        </Details>
      )}
    </div>
  )
}
