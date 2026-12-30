/**
 * Import a target: give it what the browser sent (any format the backend knows), review what was found, learn where the
 * reply and the conversation id are (from the recorded answer, or from one test message), then create the target (or,
 * from the target editor's Add Surface menu, add it to that target as a surface).
 */
import { ArrowLeft, ArrowRight } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { targetImportApi, type FoundHeader, type LearnResult, type TargetDraft } from '../../../api/targetImport'
import type { SurfaceDefaults, Target, TargetDefaults } from '../../../api/types'
import type { ImportInput } from '../../../lib/importInput'
import { cn, isAbortError } from '../../../lib/utils'
import { Button, ErrorBox, useFeedback, type DiscardPrompt } from '../../ui'
import { EditorShell, useEditorClose, type EditorLayout } from '../EditorShell'
import { CreateStep, ONE_AT_A_TIME } from './CreateStep'
import { LearnStep } from './LearnStep'
import { ReviewStep } from './ReviewStep'
import { SourceStep } from './SourceStep'
import { WS_LEARNED_FIELDS } from './websocket'

type Step = 'source' | 'review' | 'learn' | 'create'

const STEPS: { id: Step; label: string }[] = [
  { id: 'source', label: 'Input' },
  { id: 'review', label: 'Review' },
  { id: 'learn', label: 'Learn the Response' },
  { id: 'create', label: 'Create' },
]

/** Config fields the learning step fills in; kept when the review is re-run with other headers. */
const LEARNED_FIELDS = ['response_type', 'reply_path', 'chunk_path', 'done_marker', 'stream_mode', 'conversation_mode', 'conversation_id_path', 'client_id_format', 'success_path', 'error_path', 'error_code_path', 'retry_after_path', 'body_template', 'usage_prompt_tokens_path', 'usage_completion_tokens_path', 'tool_calls_path', 'tool_results_path', ...WS_LEARNED_FIELDS] as const

/** What the wizard hands back when it adds a surface to a target being edited (nothing is saved yet). */
export interface SurfaceFromImport {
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
export function ImportWizard({ layout, breadcrumb, onClose, onCreated, onSurface }: { layout: EditorLayout; breadcrumb?: ReactNode; onClose: () => void; onCreated?: (t: Target) => void; onSurface?: (s: SurfaceFromImport) => void }) {
  const { toast } = useFeedback()
  const [step, setStep] = useState<Step>('source')
  // A new step takes the focus (its first field, else its heading), so a second Enter cannot press the next step's button.
  const stepRef = useRef<HTMLDivElement>(null)
  const firstStep = useRef(true)
  useEffect(() => {
    if (firstStep.current) {
      firstStep.current = false
      return // the input has the focus when it opens
    }
    const root = stepRef.current
    if (!root) return
    const field = root.querySelector<HTMLElement>('input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not(:disabled), select:not(:disabled), textarea:not(:disabled)')
    const heading = root.querySelector<HTMLElement>('h2, h3')
    const target = field ?? heading
    if (target === heading && heading) heading.tabIndex = -1
    target?.focus()
  }, [step])
  const [input, setInput] = useState<ImportInput | null>(null)
  // A text that was sent in the chat meanwhile: finds the request that carried it.
  const [sentMessage, setSentMessage] = useState('')
  const [result, setResult] = useState<TargetDraft | null>(null)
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
  const [defaults, setDefaults] = useState<TargetDefaults>(ONE_AT_A_TIME)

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
  // Counts the path checks, so that only the latest one's answer is shown.
  const checkRef = useRef(0)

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
      const r = await targetImportApi.draft(input?.content ?? '', sentMessage.trim(), options)
      setResult(r)
      if (r.ws_frame) setWsFrame(r.ws_frame)
      if (r.draft) {
        let next = r.draft.config
        if (preserve && learned && result?.draft?.connector_type === r.draft.connector_type) {
          // Re-run with other headers: keep what was learned or edited about the response.
          next = { ...next }
          for (const k of LEARNED_FIELDS) if (k in config) next[k] = config[k]
        } else {
          const known = r.recorded
          setLearned(known)
          setFromRecording(!!known)
          if (known?.config) next = known.config
          setMessage((r.recording && r.analysis.message_value) || 'Hi')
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

  const pickRequest = (index: number) => {
    setKeep({})
    setWsFrame('')
    void analyze(index, {}, false, '')
  }

  const toggleHeader = (h: FoundHeader, on: boolean) => {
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
      const r = await targetImportApi.learn({ connector_type: connectorType, config, message, timeout_s: timeoutS, detect: !(fromRecording && learned?.ok) }, ctrl.signal)
      // Only the test that is still wanted: one that was given up (Back, another test) must not write its
      // configuration over what was changed since.
      if (abortRef.current !== ctrl || ctrl.signal.aborted) return
      setLearned(r)
      setFromRecording(false)
      if (r.config) setConfig(r.config)
      if (r.suggested_defaults) setDefaults((d) => ({ ...d, ...r.suggested_defaults }))
    } catch (e) {
      if (abortRef.current === ctrl) setLearnError(isAbortError(e) ? 'Canceled. The server may still finish the request in the background.' : e)
    } finally {
      if (abortRef.current === ctrl) setLearning(false)
    }
  }

  const checkPaths = async (cfg: Record<string, unknown>) => {
    // A truncated capture cannot be replayed: a check would report correct paths as wrong.
    if (learned?.status == null || learned.body_truncated) return
    const mine = ++checkRef.current
    setChecking(true)
    setLearnError(null)
    try {
      const r = await targetImportApi.learn({
        connector_type: connectorType,
        config: cfg,
        message,
        timeout_s: timeoutS,
        detect: false,
        replay: { status: learned.status, content_type: learned.content_type, body: learned.body, headers: learned.headers },
      })
      // The answer to the latest check only: an earlier one is about paths that were changed since.
      if (mine === checkRef.current) setChecked(r)
    } catch (e) {
      if (mine === checkRef.current) setLearnError(e)
    } finally {
      if (mine === checkRef.current) setChecking(false)
    }
  }

  const setField = (key: string, value: unknown) => {
    setConfig((c) => ({ ...c, [key]: value }))
    setChecked(null)
    // A check on its way is about the paths as they were.
    checkRef.current++
    setChecking(false)
  }

  const create = async () => {
    if (onSurface) {
      onSurface({ name: name.trim(), connector_type: connectorType, config, defaults })
      return
    }
    setBusy(true)
    setError(null)
    try {
      const t = await targetImportApi.create({ name: name.trim() || result?.draft?.name || 'Imported Target', connector_type: connectorType, config, defaults, notes })
      toast(`Created “${t.name}”`, 'ok')
      onCreated?.(t)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  // An input or any later step is work worth asking about before it is thrown away.
  const ready = !!input?.content.trim()
  const dirty = learning || step !== 'source' || ready
  const discardPrompt = learning ? LEARNING_PROMPT : undefined
  const close = useEditorClose(layout, onClose, dirty, discardPrompt)
  const draft = result?.draft ?? null
  const footer: ReactNode = (() => {
    switch (step) {
      case 'source':
        return (
          <>
            <Button onClick={() => close()}>Cancel</Button>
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
            {/* An analysis still running would come back to this step. */}
            <Button icon={<ArrowLeft className="size-3.5" />} disabled={busy} onClick={() => setStep('source')}>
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
            <Button
              icon={<ArrowLeft className="size-3.5" />}
              onClick={() => {
                // A test still on its way is given up: its answer belongs to the request as it was.
                if (learning) {
                  abortRef.current?.abort()
                  abortRef.current = null
                  setLearning(false)
                }
                setStep('review')
              }}
            >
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
    <EditorShell
      layout={layout}
      onClose={onClose}
      dirty={dirty && !busy}
      discardPrompt={discardPrompt}
      breadcrumb={breadcrumb}
      title={onSurface ? 'Import a Surface' : 'Import a Target'}
      description={`Turn what your browser sent to a chat into ${onSurface ? 'a surface of this target' : 'a target'}. Secrets stay on this machine.`}
      footer={footer}
    >
      <div ref={stepRef} className="flex flex-col gap-4">
        <StepBar step={step} lastLabel={onSurface ? 'Add' : undefined} />
        {step === 'source' && <SourceStep input={input} onInput={setInput} message={sentMessage} onMessage={setSentMessage} onError={setError} />}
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
            recordedNote={result?.recorded_note ?? null}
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
    </EditorShell>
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
