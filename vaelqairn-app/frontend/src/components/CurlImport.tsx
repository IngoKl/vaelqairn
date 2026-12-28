/**
 * Import from cURL or HAR: paste a request copied from the browser's DevTools (or choose a recording of
 * the page), review what was found, learn where the reply and the conversation id are (from one test
 * message, or from the recorded answer without sending anything), then create the target
 * (or, from the target editor's Add Surface menu, add it to that target as a surface).
 */
import { ArrowLeft, ArrowRight, CircleCheck, CircleX, FileJson, KeyRound, Send, SquareTerminal, TriangleAlert, X } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { curlImportApi, type CurlHeader, type CurlImport, type CurlRequestSummary, type HarImport, type LearnResult } from '../api/curlImport'
import type { SurfaceDefaults, Target, TargetDefaults } from '../api/types'
import { mapNames, str, templateText } from '../lib/curlImport'
import { looksLikeHar, parseHar, requestCount, type HarFile } from '../lib/har'
import { asRateUnit, RATE_UNITS } from '../lib/rateUnits'
import { cn, fmtElapsed, fmtMs, isAbortError } from '../lib/utils'
import { JsonViewer, TextBlock } from './JsonViewer'
import { NumberInput } from './SchemaForm'
import { Badge, Button, Card, Checkbox, Dialog, ErrorBox, Field, Input, Segmented, Select, Spinner, Textarea, useFeedback, useGuardedClose, Th, type DiscardPrompt } from './ui'
import { Highlighted, MODE_LABEL, UsageAndToolFields, WS_LEARNED_FIELDS, WsFrameCard, WsPathEditor, wsReplySummary } from './curlImportWs'

type Step = 'paste' | 'review' | 'learn' | 'create'
type Source = 'curl' | 'har'

const STEPS: { id: Step; label: string }[] = [
  { id: 'paste', label: 'Request' },
  { id: 'review', label: 'Review' },
  { id: 'learn', label: 'Learn the Response' },
  { id: 'create', label: 'Create' },
]

/** Config fields the learning step fills in; kept when the review is re-run with other headers. */
const LEARNED_FIELDS = ['response_type', 'reply_path', 'chunk_path', 'done_marker', 'stream_mode', 'conversation_mode', 'conversation_id_path', 'client_id_format', 'success_path', 'error_path', 'error_code_path', 'retry_after_path', 'body_template', 'usage_prompt_tokens_path', 'usage_completion_tokens_path', 'tool_calls_path', 'tool_results_path', ...WS_LEARNED_FIELDS] as const

const CONNECTOR_LABEL: Record<string, string> = {
  http_chat: 'HTTP Chat (Declarative)',
  openai_chat: 'OpenAI-Compatible Chat',
  openai_responses: 'OpenAI Responses API',
  anthropic: 'Anthropic (Claude)',
  ws_chat: 'WebSocket Chat',
}

/** The endpoint a draft will call: model-API connectors derive it from their base URL. */
function draftEndpoint(connectorType: string, config: Record<string, unknown>): string {
  if (connectorType === 'openai_chat') return `${str(config, 'base_url')}/chat/completions`
  if (connectorType === 'openai_responses') return `${str(config, 'base_url')}/responses`
  if (connectorType === 'anthropic') return `${str(config, 'base_url')}/v1/messages`
  return str(config, 'url')
}
const FORMAT_LABEL: Record<string, string> = { json: 'JSON', sse: 'SSE Stream', ndjson: 'NDJSON Stream', text: 'Plain Text', empty: 'Empty', ws: 'WebSocket Frames' }
const STREAM_MODE_LABEL: Record<string, string> = { delta: 'Delta (New Text per Event)', cumulative: 'Cumulative (Whole Text per Event)', auto: 'Auto-Detect' }
const ID_FORMAT_LABEL: Record<string, string> = { token: 'Token', uuid: 'UUID', hex: 'Hex (32 Digits)' }

const DEFAULT_DEFAULTS: TargetDefaults = { max_concurrency: 1, rate_limit: null, rate_unit: 'second', timeout_s: null }

/** What the wizard hands back when it adds a surface to a target being edited (nothing is saved yet). */
export interface CurlSurfaceDraft {
  name: string
  connector_type: string
  config: Record<string, unknown>
  defaults: SurfaceDefaults
}

const LEARNING_PROMPT: DiscardPrompt = {
  title: 'Stop the Test and Close?',
  body: 'The test message is still waiting for its reply. Closing stops waiting (the server may still finish the request) and discards this import.',
  confirmLabel: 'Stop and Close',
}

/**
 * The wizard. With ``onSurface`` its last step adds the result to the target being edited (as an
 * unsaved surface) instead of creating a new target with ``onCreated``.
 */
export function CurlImportDialog({ onClose, onCreated, onSurface }: { onClose: () => void; onCreated?: (t: Target) => void; onSurface?: (s: CurlSurfaceDraft) => void }) {
  const { toast } = useFeedback()
  const [step, setStep] = useState<Step>('paste')
  // A new step takes the focus (its first field, else its heading), so a second Enter cannot press the next step's button.
  const stepRef = useRef<HTMLDivElement>(null)
  const firstStep = useRef(true)
  useEffect(() => {
    if (firstStep.current) {
      firstStep.current = false
      return // the dialog focuses the cURL field when it opens
    }
    const root = stepRef.current
    if (!root) return
    const field = root.querySelector<HTMLElement>('input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not(:disabled), select:not(:disabled), textarea:not(:disabled)')
    const heading = root.querySelector<HTMLElement>('h2, h3')
    const target = field ?? heading
    if (target === heading && heading) heading.tabIndex = -1
    target?.focus()
  }, [step])
  const [source, setSource] = useState<Source>('curl')
  const [curl, setCurl] = useState('')
  const [har, setHar] = useState<HarFile | null>(null)
  // A text typed into the chat while recording: finds the request that carried it.
  const [harMessage, setHarMessage] = useState('')
  const [result, setResult] = useState<CurlImport | HarImport | null>(null)
  const [keep, setKeep] = useState<Record<string, boolean>>({})
  // A WebSocket request has no body: a frame the page sent shows how messages are sent.
  const [wsFrame, setWsFrame] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  // The working draft: the analyzed config, then updated by learning and by hand.
  const [connectorType, setConnectorType] = useState('http_chat')
  const [config, setConfig] = useState<Record<string, unknown>>({})
  const [name, setName] = useState('')
  const [notes, setNotes] = useState('')
  const [defaults, setDefaults] = useState<TargetDefaults>(DEFAULT_DEFAULTS)

  // Learning
  const [message, setMessage] = useState('Hi')
  const [timeoutS, setTimeoutS] = useState(180)
  const [learning, setLearning] = useState(false)
  const [startedAt, setStartedAt] = useState(0)
  const [now, setNow] = useState(0)
  const [learned, setLearned] = useState<LearnResult | null>(null)
  // ``learned`` came from the recorded answer: nothing was sent yet.
  const [fromRecording, setFromRecording] = useState(false)
  const [checked, setChecked] = useState<LearnResult | null>(null)
  const [checking, setChecking] = useState(false)
  const [learnError, setLearnError] = useState<unknown>(null)
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    if (!learning) return
    const t = setInterval(() => setNow(Date.now()), 100)
    return () => clearInterval(t)
  }, [learning])
  useEffect(() => () => abortRef.current?.abort(), [])

  /** ``preserve``: the same request with other headers, so keep what was learned about the response. */
  const analyze = async (index: number | null, keepOverrides: Record<string, boolean>, preserve = false, frame = wsFrame) => {
    setBusy(true)
    setError(null)
    try {
      const options = { index, keep: keepOverrides, wsFrame: frame.trim() || undefined }
      const recording = source === 'har' && har ? await curlImportApi.analyzeHar(har.har, harMessage.trim(), options) : null
      const r = recording ?? (await curlImportApi.analyze(curl, options))
      setResult(r)
      if (recording?.ws_frame) setWsFrame(recording.ws_frame)
      if (r.draft) {
        let next = r.draft.config
        if (preserve && learned && result?.draft?.connector_type === r.draft.connector_type) {
          // Re-run with other headers: keep what was learned or edited about the response.
          next = { ...next }
          for (const k of LEARNED_FIELDS) if (k in config) next[k] = config[k]
        } else {
          const known = recording?.recorded ?? null
          setLearned(known)
          setFromRecording(!!known)
          if (known?.config) next = known.config
          setMessage(recording?.analysis.message_value || 'Hi')
          setChecked(null)
          setName(r.draft.name)
          setNotes(r.draft.notes)
          setDefaults({ ...r.draft.defaults, ...known?.suggested_defaults })
        }
        setConnectorType(r.draft.connector_type)
        setConfig(next)
      }
      setStep('review')
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  const readHar = (text: string, name: string) => {
    setError(null)
    try {
      setHar(parseHar(text, name))
    } catch (e) {
      setHar(null)
      setError(e)
    }
  }

  const openHar = async (file: File) => {
    try {
      readHar(await file.text(), file.name)
    } catch (e) {
      setError(e)
    }
  }

  const pickRequest = (index: number) => {
    setKeep({})
    setWsFrame('')
    void analyze(index, {}, false, '')
  }

  const toggleHeader = (h: CurlHeader, on: boolean) => {
    const next = { ...keep, [h.name]: on }
    setKeep(next)
    void analyze(result?.selected ?? null, next, true)
  }

  const sendTest = async () => {
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setLearning(true)
    setStartedAt(Date.now())
    setNow(Date.now())
    setLearnError(null)
    setChecked(null)
    try {
      const r = await curlImportApi.learn({ connector_type: connectorType, config, message, timeout_s: timeoutS, detect: !(fromRecording && learned?.ok) }, ctrl.signal)
      setLearned(r)
      setFromRecording(false)
      if (r.config) setConfig(r.config)
      if (r.suggested_defaults) setDefaults((d) => ({ ...d, ...r.suggested_defaults }))
    } catch (e) {
      setLearnError(isAbortError(e) ? 'Cancelled. The server may still finish the request in the background.' : e)
    } finally {
      setLearning(false)
    }
  }

  const checkPaths = async (cfg: Record<string, unknown>) => {
    // A truncated capture cannot be replayed: a check would report correct paths as wrong.
    if (learned?.status == null || learned.body_truncated) return
    setChecking(true)
    setLearnError(null)
    try {
      setChecked(
        await curlImportApi.learn({
          connector_type: connectorType,
          config: cfg,
          message,
          timeout_s: timeoutS,
          detect: false,
          replay: { status: learned.status, content_type: learned.content_type, body: learned.body, headers: learned.headers },
        }),
      )
    } catch (e) {
      setLearnError(e)
    } finally {
      setChecking(false)
    }
  }

  const setField = (key: string, value: unknown) => {
    setConfig((c) => ({ ...c, [key]: value }))
    setChecked(null)
  }

  const create = async () => {
    if (onSurface) {
      onSurface({ name: name.trim(), connector_type: connectorType, config, defaults })
      return
    }
    setBusy(true)
    setError(null)
    try {
      const t = await curlImportApi.create({ name: name.trim() || result?.draft?.name || 'Imported target', connector_type: connectorType, config, defaults, notes })
      toast(`Created “${t.name}”`, 'ok')
      onCreated?.(t)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  // A pasted command or any later step is work worth asking about before it is thrown away.
  const ready = source === 'har' ? !!har : !!curl.trim()
  const dirty = learning || step !== 'paste' || !!curl.trim() || !!har
  const discardPrompt = learning ? LEARNING_PROMPT : undefined
  const requestClose = useGuardedClose((open) => !open && onClose(), dirty, discardPrompt)
  const draft = result?.draft ?? null
  const footer: ReactNode = (() => {
    switch (step) {
      case 'paste':
        return (
          <>
            <Button onClick={() => void requestClose(false)}>Cancel</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={!ready}
              icon={<ArrowRight className="size-3.5" />}
              onClick={() => {
                setKeep({})
                setWsFrame('')
                void analyze(null, {}, false, '')
              }}
            >
              Analyze
            </Button>
          </>
        )
      case 'review':
        return (
          <>
            <Button icon={<ArrowLeft className="size-3.5" />} onClick={() => setStep('paste')}>
              Back
            </Button>
            <Button variant="primary" disabled={!draft || busy} icon={<ArrowRight className="size-3.5" />} onClick={() => setStep('learn')}>
              Continue
            </Button>
          </>
        )
      case 'learn':
        return (
          <>
            <Button icon={<ArrowLeft className="size-3.5" />} onClick={() => setStep('review')}>
              Back
            </Button>
            <Button variant={learned?.ok ? 'primary' : 'secondary'} disabled={learning} icon={<ArrowRight className="size-3.5" />} onClick={() => setStep('create')}>
              {learned ? 'Continue' : 'Skip'}
            </Button>
          </>
        )
      case 'create':
        return (
          <>
            <Button icon={<ArrowLeft className="size-3.5" />} onClick={() => setStep('learn')}>
              Back
            </Button>
            <Button variant="primary" loading={busy} onClick={() => void create()}>
              {onSurface ? 'Add as Surface' : 'Create Target'}
            </Button>
          </>
        )
    }
  })()

  return (
    <Dialog
      open
      wide
      onOpenChange={(v) => !v && onClose()}
      dirty={dirty}
      discardPrompt={discardPrompt}
      title={onSurface ? 'Add a Surface from cURL or HAR' : 'Import from cURL or HAR'}
      description={`Turn a request copied or recorded with your browser's developer tools into ${onSurface ? 'a surface of this target' : 'a target'}. Secrets stay on this machine.`}
      footer={footer}
    >
      <div ref={stepRef} className="flex flex-col gap-4">
        <StepBar step={step} lastLabel={onSurface ? 'Add' : undefined} />
        {step === 'paste' && (
          <>
            <Segmented
              label="Import From"
              value={source}
              options={[
                { value: 'curl', label: 'cURL Command' },
                { value: 'har', label: 'HAR File' },
              ]}
              onChange={(v) => {
                setSource(v)
                setError(null)
              }}
            />
            {source === 'curl' ? (
              <PasteStep
                curl={curl}
                onChange={(text) => {
                  setError(null)
                  if (looksLikeHar(text)) {
                    // Chrome's "Copy all as HAR", pasted into the wrong field.
                    setSource('har')
                    readHar(text, 'Pasted HAR')
                  } else setCurl(text)
                }}
              />
            ) : (
              <HarStep file={har} onFile={(f) => void openHar(f)} message={harMessage} onMessage={setHarMessage} />
            )}
          </>
        )}
        {step === 'review' && result && (
          <ReviewStep
            result={result}
            config={config}
            connectorType={connectorType}
            busy={busy}
            onPick={pickRequest}
            onToggle={toggleHeader}
            ws={{ frame: wsFrame, onFrame: setWsFrame, onApply: () => void analyze(result.selected, keep, true) }}
          />
        )}
        {step === 'learn' && (
          <LearnStep
            connectorType={connectorType}
            config={config}
            message={message}
            onMessage={setMessage}
            timeoutS={timeoutS}
            onTimeout={setTimeoutS}
            learning={learning}
            elapsedS={learning ? (now - startedAt) / 1000 : null}
            learned={learned}
            fromRecording={fromRecording}
            recordedNote={(result && 'recorded_note' in result && result.recorded_note) || null}
            checked={checked}
            checking={checking}
            error={learnError}
            onSend={() => void sendTest()}
            onCancel={() => abortRef.current?.abort()}
            onField={setField}
            onCheck={(cfg) => void checkPaths(cfg)}
          />
        )}
        {step === 'create' && (
          <CreateStep
            name={name}
            onName={setName}
            notes={notes}
            onNotes={setNotes}
            defaults={defaults}
            onDefaults={setDefaults}
            connectorType={connectorType}
            config={config}
            learned={learned}
            fromRecording={fromRecording}
            suggested={learned?.suggested_defaults ?? null}
            asSurface={!!onSurface}
          />
        )}
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}

function StepBar({ step, lastLabel }: { step: Step; lastLabel?: string }) {
  const at = STEPS.findIndex((s) => s.id === step)
  const steps = lastLabel ? STEPS.map((s) => (s.id === 'create' ? { ...s, label: lastLabel } : s)) : STEPS
  return (
    <ol className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
      {steps.map((s, i) => (
        <li key={s.id} className={cn('flex items-center gap-2', i === at ? 'font-semibold text-fg' : i < at ? 'text-muted' : 'text-faint')} aria-current={i === at ? 'step' : undefined}>
          <span className={cn('flex size-5 items-center justify-center rounded-full border text-[11px] tabular', i === at ? 'border-accent bg-accent text-accent-fg' : i < at ? 'border-accent/40 text-accent' : 'border-line')}>{i + 1}</span>
          {s.label}
          {i < STEPS.length - 1 && <span className="text-faint">›</span>}
        </li>
      ))}
    </ol>
  )
}

function PasteStep({ curl, onChange }: { curl: string; onChange: (v: string) => void }) {
  return (
    <Field
      label="cURL Command"
      help={
        <>
          In your browser's DevTools, Network tab, right-click the chat request → Copy → Copy as cURL (bash or cmd both work). Pasting several commands (Copy All as cURL) is fine: the chat request is picked for you. A chat that talks over a WebSocket or Socket.IO: copy the WebSocket request (filter WS). PowerShell and fetch() copies aren't supported.
        </>
      }
    >
      <Textarea rows={14} className="font-mono text-xs" spellCheck={false} autoFocus value={curl} onChange={(e) => onChange(e.target.value)} placeholder={"curl 'https://example.test/api/chat' \\\n  -H 'Content-Type: application/json' \\\n  --data-raw '{\"message\":\"Hi\"}'"} />
    </Field>
  )
}

function HarStep({ file, onFile, message, onMessage }: { file: HarFile | null; onFile: (f: File) => void; message: string; onMessage: (v: string) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  return (
    <div className="flex flex-col gap-4">
      <ol className="flex list-decimal flex-col gap-1 pl-5 text-[13px] text-muted">
        <li>Open the chat in your browser, then DevTools (F12) with the Network tab, and reload the page.</li>
        <li>Start a new conversation, send a message, wait for the reply, and send a second one.</li>
        <li>Choose Export HAR in the Network tab. If the chat needs a login, export it with sensitive data: Chrome and Edge leave cookies and tokens out otherwise.</li>
      </ol>
      <div
        onDragOver={(e) => {
          if (!e.dataTransfer.types.includes('Files')) return
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0])
        }}
        className={cn('flex flex-col items-center gap-2 rounded-md border border-dashed px-4 py-8 text-center text-[13px]', over ? 'border-accent bg-accent-soft' : 'border-line')}
      >
        <FileJson className={cn('size-6', file ? 'text-accent' : 'text-faint')} />
        <div role="status">
          {file ? (
            <>
              <span className="font-medium break-all">{file.name}</span> <span className="text-muted">· {requestCount(file.requests)}</span>
            </>
          ) : (
            <span className="text-muted">Drop a .har file here, or</span>
          )}
        </div>
        <Button size="sm" onClick={() => input.current?.click()}>
          {file ? 'Choose Another File' : 'Choose File'}
        </Button>
        <input
          ref={input}
          type="file"
          accept=".har,.json,application/json"
          className="hidden"
          aria-label="HAR File"
          onChange={(e) => {
            const chosen = e.target.files?.[0]
            e.target.value = '' // the same file can be chosen again
            if (chosen) onFile(chosen)
          }}
        />
      </div>
      <Field label="Message You Sent (Optional)" help="A message you typed while recording. It finds the right request when the page sends many; without it, the most chat-like one is taken.">
        <Input value={message} onChange={(e) => onMessage(e.target.value)} />
      </Field>
      <p className="text-xs text-muted">The file is read on this machine and not kept; only the target you create is saved. A recording with sensitive data holds your session, so treat the file like a password.</p>
    </div>
  )
}

/* ------------------------------------------------------------------ review */
function ReviewStep({
  result,
  config,
  connectorType,
  busy,
  onPick,
  onToggle,
  ws,
}: {
  result: CurlImport
  config: Record<string, unknown>
  connectorType: string
  busy: boolean
  onPick: (index: number) => void
  onToggle: (h: CurlHeader, on: boolean) => void
  ws: { frame: string; onFrame: (v: string) => void; onApply: () => void }
}) {
  const isWs = connectorType === 'ws_chat'
  const selected = result.requests.find((r) => r.index === result.selected) ?? null
  const omitted = 'omitted' in result && typeof result.omitted === 'number' ? result.omitted : null
  return (
    <div className="flex flex-col gap-4">
      {result.requests.length > 1 && <RequestList requests={result.requests} selected={result.selected} omitted={omitted} busy={busy} onPick={onPick} />}
      {result.warnings.length > 0 && <Warnings items={result.warnings} />}
      {selected && result.draft && (
        <>
          <Card title="Request" bodyClassName="p-4">
            <div className="flex flex-col gap-2 text-[13px]">
              <div className="flex min-w-0 items-center gap-2">
                <Badge tone="accent">{isWs ? (str(config, 'protocol') === 'socketio' ? 'Socket.IO' : 'WebSocket') : selected.method}</Badge>
                <code className="min-w-0 font-mono text-xs break-all">{draftEndpoint(connectorType, config)}</code>
              </div>
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                <dt className="text-muted">Connector</dt>
                <dd>{CONNECTOR_LABEL[connectorType] ?? connectorType}</dd>
                <dt className="text-muted">Message Field</dt>
                <dd>
                  {result.analysis.message_field && (!isWs || result.analysis.frame_given) ? <code className="font-mono">{result.analysis.message_field}</code> : <span className="text-warn">{isWs ? 'No example frame yet' : 'Not found'}</span>}
                  {result.analysis.message_value ? <span className="text-muted"> · {omitted === null ? 'copied' : 'recorded'} value “{result.analysis.message_value.slice(0, 80)}”</span> : null}
                </dd>
                {isWs && Array.isArray(config.subprotocols) && config.subprotocols.length > 0 && (
                  <>
                    <dt className="text-muted">Subprotocols</dt>
                    <dd className="font-mono">{(config.subprotocols as string[]).join(', ')}</dd>
                  </>
                )}
                {followupOf(config) && (
                  <>
                    <dt className="text-muted">Reply</dt>
                    <dd className="min-w-0 break-all">
                      Fetched with a second request: <code className="font-mono">{followupOf(config)}</code>
                    </dd>
                  </>
                )}
                {(connectorType === 'http_chat' || isWs) && (
                  <>
                    <dt className="text-muted">Conversation ID</dt>
                    <dd>
                      {result.analysis.conversation_field ? <code className="font-mono">{result.analysis.conversation_field}</code> : <span className="text-muted">None in the request</span>}
                      <span className="text-muted">
                        {' '}
                        · {MODE_LABEL[str(config, 'conversation_mode')] ?? str(config, 'conversation_mode')}
                        {str(config, 'conversation_mode') === 'client_id' && ` (${ID_FORMAT_LABEL[str(config, 'client_id_format')] ?? str(config, 'client_id_format')})`}
                      </span>
                    </dd>
                    <SecretNames label="Cookies" names={mapNames(config, 'cookies')} note="secret; renewed when the server sets new ones, per conversation" />
                    <SecretNames label="Secret Headers" names={mapNames(config, 'secret_headers')} note="secret" />
                    {str(config, 'history_system') && (
                      <>
                        <dt className="text-muted">System Message</dt>
                        <dd className="min-w-0 truncate" title={str(config, 'history_system')}>
                          “{str(config, 'history_system').slice(0, 120)}” <span className="text-muted">· sent first in {'{{history}}'}</span>
                        </dd>
                      </>
                    )}
                  </>
                )}
                {['openai_chat', 'openai_responses', 'anthropic'].includes(connectorType) && (
                  <>
                    <dt className="text-muted">Model</dt>
                    <dd className="font-mono">{str(config, 'model') || '—'}</dd>
                    <dt className="text-muted">Stream</dt>
                    <dd>{config.stream ? 'Yes' : 'No'}</dd>
                  </>
                )}
                <dt className="text-muted">TLS Verification</dt>
                <dd>{config.verify_tls === false ? <span className="text-warn">Off (--insecure)</span> : 'On'}</dd>
              </dl>
            </div>
          </Card>
          {connectorType === 'http_chat' && <TemplateCard config={config} />}
          {isWs && <WsFrameCard config={config} frame={ws.frame} onFrame={ws.onFrame} onApply={ws.onApply} busy={busy} />}
          <HeaderTable headers={result.headers} busy={busy} onToggle={onToggle} />
        </>
      )}
    </div>
  )
}

/** A definition-list row naming secret entries (cookies, secret headers) without their values. */
function SecretNames({ label, names, note }: { label: string; names: string[]; note: string }) {
  if (!names.length) return null
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0">
        <span className="font-mono">{names.join(', ')}</span>
        <span className="text-muted"> · {note}</span>
      </dd>
    </>
  )
}

/** The request of ``http_chat`` that fetches the reply, as "METHOD address"; '' for a reply that comes with the first. */
function followupOf(config: Record<string, unknown>): string {
  const f = config.followup as { method?: string; url?: string } | null | undefined
  return f?.url ? `${f.method ?? 'GET'} ${f.url}` : ''
}

/** ``omitted``: how many static files a recording holds besides (``null``: the requests were pasted). */
function RequestList({ requests, selected, omitted, busy, onPick }: { requests: CurlRequestSummary[]; selected: number | null; omitted: number | null; busy: boolean; onPick: (index: number) => void }) {
  const recorded = omitted !== null
  const [all, setAll] = useState(false)
  // A recording holds everything the page did, so the list starts with what may be the chat.
  const likely = requests.filter((r) => r.chat_like || r.index === selected)
  const shown = recorded && !all && likely.length ? likely : requests
  const others = requests.length - likely.length
  return (
    <Card
      title={recorded ? 'Requests in the File' : 'Requests in the Paste'}
      subtitle={`The most chat-like request is selected. ${recorded ? 'Pick another one to import that instead.' : 'Skipped requests are grayed out; pick one to import it anyway.'}${omitted ? ` Not listed: ${requestCount(omitted)} for images, scripts and the like.` : ''}`}
      actions={
        recorded && likely.length > 0 && others > 0 ? (
          <Button size="sm" variant="ghost" onClick={() => setAll(!all)}>
            {all ? 'Show Chat Requests Only' : `Show ${others} Other Request${others === 1 ? '' : 's'}`}
          </Button>
        ) : undefined
      }
      bodyClassName="p-0"
    >
      <ul className="max-h-56 divide-y divide-line overflow-y-auto">
        {shown.map((r) => {
          const active = r.index === selected
          return (
            <li key={r.index}>
              <button
                type="button"
                disabled={busy}
                onClick={() => onPick(r.index)}
                className={cn('flex w-full items-center gap-2 px-4 py-2 text-left text-xs hover:bg-surface-2', active && 'bg-accent-soft', !r.chat_like && !active && 'text-faint')}
                aria-pressed={active}
              >
                <span className="w-5 shrink-0 text-faint tabular">{r.index + 1}</span>
                <Badge tone={r.chat_like ? 'accent' : 'neutral'}>{r.method}</Badge>
                <span className="min-w-0 flex-1 truncate font-mono" title={r.url}>
                  {r.url || '—'}
                </span>
                {recorded && r.message_value && <span className="max-w-[35%] shrink-0 truncate text-muted">“{r.message_value}”</span>}
                {r.skip_reason ? <span className="shrink-0 italic">{r.skip_reason}</span> : <Badge tone="ok">Chat Request</Badge>}
              </button>
            </li>
          )
        })}
      </ul>
    </Card>
  )
}

function TemplateCard({ config }: { config: Record<string, unknown> }) {
  const body = templateText(config.body_template)
  const query = config.query && typeof config.query === 'object' && Object.keys(config.query).length ? templateText(config.query) : ''
  return (
    <Card title="Body Template" subtitle="Each message you send replaces {{message}}; the conversation id replaces {{conversation_id}}. Edit it later in the target editor." bodyClassName="p-0">
      <pre className="max-h-64 overflow-auto p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-all">{body ? <Highlighted text={body} /> : <span className="text-faint italic">No body</span>}</pre>
      {query && (
        <div className="border-t border-line">
          <div className="px-3 pt-2 text-xs font-medium text-muted">Query Parameters</div>
          <pre className="overflow-auto p-3 font-mono text-[11.5px] whitespace-pre-wrap break-all">
            <Highlighted text={query} />
          </pre>
        </div>
      )}
    </Card>
  )
}

function HeaderTable({ headers, busy, onToggle }: { headers: CurlHeader[]; busy: boolean; onToggle: (h: CurlHeader, on: boolean) => void }) {
  if (!headers.length) return null
  return (
    <Card title="Headers" subtitle="Browser-only headers are dropped by default. Credentials go into the connector's secret fields and are masked." bodyClassName="p-0" actions={busy ? <Spinner /> : undefined}>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
            <tr>
              <Th className="w-14">Keep</Th>
              <Th>Header</Th>
              <Th>Value</Th>
              <Th>Why</Th>
            </tr>
          </thead>
          <tbody>
            {headers.map((h) => (
              <tr key={h.name} className={cn('border-t border-line align-top', !h.keep && 'text-faint')}>
                <td className="px-3 py-2">
                  <Checkbox checked={h.keep} disabled={busy} onChange={(on) => onToggle(h, on)} ariaLabel={`Keep ${h.name}`} />
                </td>
                <td className="px-3 py-2 font-mono whitespace-nowrap">
                  {h.name}
                  {h.secret && (
                    <Badge tone="warn" className="ml-1.5" title="Stored in a secret field and masked">
                      <KeyRound className="size-3" /> Secret
                    </Badge>
                  )}
                </td>
                <td className="max-w-[260px] px-3 py-2">
                  <div className="truncate font-mono" title={h.secret ? undefined : h.value_preview}>
                    {h.value_preview}
                  </div>
                  {h.keep && h.stored_as && h.stored_as !== 'Header' && <div className="mt-0.5 text-[11px] text-muted">{h.stored_as}</div>}
                </td>
                <td className="px-3 py-2 text-muted">{h.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

function Warnings({ items, tone = 'warn' }: { items: string[]; tone?: 'warn' | 'info' }) {
  return (
    <ul className={cn('flex flex-col gap-1.5 rounded-md border px-3 py-2 text-[12.5px]', tone === 'warn' ? 'border-warn/30 bg-warn-soft' : 'border-info/30 bg-info-soft')}>
      {items.map((w, i) => (
        <li key={i} className="flex gap-2">
          <TriangleAlert className={cn('mt-0.5 size-3.5 shrink-0', tone === 'warn' ? 'text-warn' : 'text-info')} />
          <span>{w}</span>
        </li>
      ))}
    </ul>
  )
}

/* ------------------------------------------------------------------ learn */
function LearnStep(props: {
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

/* ------------------------------------------------------------------ create */
function CreateStep({
  name,
  onName,
  notes,
  onNotes,
  defaults,
  onDefaults,
  connectorType,
  config,
  learned,
  fromRecording,
  suggested,
  asSurface,
}: {
  name: string
  onName: (v: string) => void
  notes: string
  onNotes: (v: string) => void
  defaults: TargetDefaults
  onDefaults: (d: TargetDefaults) => void
  connectorType: string
  config: Record<string, unknown>
  learned: LearnResult | null
  fromRecording: boolean
  suggested: LearnResult['suggested_defaults']
  /** Added to the target being edited: a surface name, its pacing override, no notes. */
  asSurface: boolean
}) {
  return (
    <div className="flex flex-col gap-4">
      <Field label={asSurface ? 'Surface Name' : 'Name'} help={asSurface ? 'Optional; the kind is used otherwise.' : undefined}>
        <Input value={name} autoFocus onChange={(e) => onName(e.target.value)} />
      </Field>
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Max Concurrency" help="Browser sessions usually handle one request at a time; raise it if the system handles parallel requests.">
          <NumberInput ariaLabel="Max Concurrency" integer min={1} max={512} fallback={DEFAULT_DEFAULTS.max_concurrency} value={defaults.max_concurrency} onChange={(v) => onDefaults({ ...defaults, max_concurrency: typeof v === 'number' ? Math.max(1, v) : DEFAULT_DEFAULTS.max_concurrency })} />
        </Field>
        <Field label="Rate Limit" help={suggested ? `Suggested from the server's rate-limit header (${suggested.rate_limit} per ${suggested.rate_unit}; a header without a window counts per minute).` : 'Empty = unlimited'}>
          <Input type="number" min={0} step="any" value={defaults.rate_limit ?? ''} onChange={(e) => onDefaults({ ...defaults, rate_limit: e.target.value === '' ? null : Number(e.target.value) })} />
        </Field>
        <Field label="Per">
          <Select value={defaults.rate_unit} onChange={(e) => onDefaults({ ...defaults, rate_unit: asRateUnit(e.target.value, defaults.rate_unit) })}>
            {RATE_UNITS.map((u) => (
              <option key={u.value} value={u.value}>
                {u.label}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      {!asSurface && (
        <Field label="Notes">
          <Textarea rows={2} value={notes} onChange={(e) => onNotes(e.target.value)} />
        </Field>
      )}
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-md border border-line bg-surface-2 px-3 py-2 text-xs">
        <dt className="text-muted">Connector</dt>
        <dd>{CONNECTOR_LABEL[connectorType] ?? connectorType}</dd>
        <dt className="text-muted">Endpoint</dt>
        <dd className="font-mono break-all">{str(config, 'url') || str(config, 'base_url')}</dd>
        {connectorType === 'http_chat' && (
          <>
            <dt className="text-muted">Reply</dt>
            <dd className="font-mono">
              {str(config, 'response_type') === 'json' ? str(config, 'reply_path') : `${str(config, 'response_type')} · ${str(config, 'chunk_path') || 'raw data'}${str(config, 'stream_mode') && str(config, 'stream_mode') !== 'delta' ? ` · ${str(config, 'stream_mode')}` : ''}`}
            </dd>
            <dt className="text-muted">Conversation</dt>
            <dd>
              {MODE_LABEL[str(config, 'conversation_mode')] ?? str(config, 'conversation_mode')}
              {str(config, 'conversation_id_path') && <span className="font-mono text-muted"> · {str(config, 'conversation_id_path')}</span>}
            </dd>
            <SecretNames label="Cookies" names={mapNames(config, 'cookies')} note="each conversation starts from these; Cookie Scope in the target editor" />
          </>
        )}
        {connectorType === 'ws_chat' && (
          <>
            <dt className="text-muted">Reply</dt>
            <dd className="font-mono">{wsReplySummary(config)}</dd>
            <dt className="text-muted">Conversation</dt>
            <dd>
              {MODE_LABEL[str(config, 'conversation_mode')] ?? str(config, 'conversation_mode')}
              {str(config, 'conversation_id_path') && <span className="font-mono text-muted"> · {str(config, 'conversation_id_path')}</span>}
            </dd>
            <SecretNames label="Cookies" names={mapNames(config, 'cookies')} note="sent with each connection's handshake" />
          </>
        )}
        {(connectorType === 'http_chat' || connectorType === 'ws_chat') && (
          <>
            <dt className="text-muted">Tool Calls</dt>
            <dd className="font-mono">{str(config, 'tool_calls_path') || 'not mapped'}</dd>
            <dt className="text-muted">Token Usage</dt>
            <dd className="font-mono">{[str(config, 'usage_prompt_tokens_path'), str(config, 'usage_completion_tokens_path')].filter(Boolean).join(' · ') || 'estimated'}</dd>
          </>
        )}
        <dt className="text-muted">Timeout</dt>
        <dd>{str(config, 'timeout_s')} s</dd>
        <dt className="text-muted">Response</dt>
        <dd>{learned ? (learned.ok ? <span className="text-ok">{fromRecording ? 'Learned from the recording, no message sent yet' : 'Learned from a test message'}</span> : <span className="text-warn">{fromRecording ? 'No reply found in the recording' : 'Test message found no reply'}</span>) : <span className="text-warn">Not tested</span>}</dd>
      </dl>
      <p className="text-xs text-muted">
        <SquareTerminal className="mr-1 inline size-3.5 align-[-2px]" />
        {asSurface ? 'The surface is added to the target editor, unsaved: save the target to keep it. Use' : 'After creating it, the target editor opens: use'} Test Connection there to check it again, and add a login setup request if the browser session cookie should not be relied on for long runs.
      </p>
    </div>
  )
}
