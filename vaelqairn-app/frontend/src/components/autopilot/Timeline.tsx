import { useQuery } from '@tanstack/react-query'
import { AppWindow, ArrowDownUp, ChevronRight, Compass, Hand, Info, MessageSquare, Play, SlidersHorizontal, type LucideIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../../api/client'
import { isActive, keys } from '../../api/hooks'
import type { AutopilotSessionDetail, AutopilotSite, AutopilotStep, WrittenPrompts } from '../../api/types'
import { digestOf, filterSteps, PHASES, sessionActive, STEP_FILTERS, textOf, type StepFilter } from '../../lib/autopilot'
import { DEPTH_LABEL, isDepth } from '../../lib/depth'
import { chatPath, notePath, runDetailPath } from '../../lib/paths'
import { cn, display, fmtDate, fmtDuration, fmtInt, fmtTime, humanize, plural } from '../../lib/utils'
import { ProgressBar } from '../status'
import { Badge, Button, Card, ErrorBox, Select, Spinner } from '../ui'
import { ResultBadge, StepStatusBadge, TargetBadge } from './badges'
import { Refused, Screenshot } from './BrowserPanel'

const KIND_ICON: Record<AutopilotStep['kind'], LucideIcon> = {
  decision: Compass,
  browser: AppWindow,
  run: Play,
  chat: MessageSquare,
  guidance: Hand,
  control: SlidersHorizontal,
  note: Info,
}

/** Details of a step that have a place of their own above the list of the rest. */
const SHOWN = new Set(['module', 'depth', 'test', 'digest', 'message', 'reply', 'result_id', 'error', 'run_status', 'requests', 'warnings', 'note_id', 'helper', 'refused', 'target_id', 'prompt_set'])

/** Every step of a session with its reason: newest first when opened at work, else in order. */
export function Timeline({ session }: { session: AutopilotSessionDetail }) {
  const [filter, setFilter] = useState<StepFilter>('all')
  const [targetId, setTargetId] = useState('')
  // Fixed when opened: a session that ends must not turn the list round under its reader.
  const [order, setOrder] = useState<'newest' | 'oldest'>(() => (sessionActive(session) ? 'newest' : 'oldest'))
  const steps = filterSteps(session.steps, filter, targetId)
  const rows = order === 'newest' ? steps.toReversed() : steps

  return (
    <Card
      title="Timeline"
      subtitle={`${fmtInt(steps.length)} of ${fmtInt(session.steps.length)} steps`}
      actions={
        <>
          {session.targets.length > 1 && (
            <Select aria-label="Target" className="w-auto" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              <option value="">All Targets</option>
              {session.targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </Select>
          )}
          <Select aria-label="Steps Shown" className="w-auto" value={filter} onChange={(e) => setFilter(STEP_FILTERS.find((f) => f.id === e.target.value)?.id ?? 'all')}>
            {STEP_FILTERS.map((f) => (
              <option key={f.id} value={f.id}>
                {f.label}
              </option>
            ))}
          </Select>
          <Button size="sm" icon={<ArrowDownUp className="size-3.5" />} onClick={() => setOrder(order === 'newest' ? 'oldest' : 'newest')}>
            {order === 'newest' ? 'Newest First' : 'Oldest First'}
          </Button>
        </>
      }
      bodyClassName="p-0"
    >
      {rows.length === 0 ? (
        <p className="p-4 text-[13px] text-muted">{session.steps.length ? 'No step matches the filter.' : 'The first step is about to start.'}</p>
      ) : (
        <ol>
          {rows.map((step, i) => (
            <li key={step.id}>
              {step.phase !== rows[i - 1]?.phase && <p className="border-b border-line bg-surface-2 px-4 py-1 text-[11px] font-medium text-muted">{PHASES.find((p) => p.id === step.phase)?.label ?? step.phase}</p>}
              <Step step={step} session={session} />
            </li>
          ))}
        </ol>
      )}
    </Card>
  )
}

function Step({ step, session }: { step: AutopilotStep; session: AutopilotSessionDetail }) {
  const [open, setOpen] = useState(false)
  const Icon = KIND_ICON[step.kind] ?? Info
  const digest = digestOf(step)
  // The judge's own check says nothing about the application, so it gets no result badge.
  const verdict = step.detail.helper ? null : digest
  const target = session.targets.find((t) => t.id === step.target_id)
  const { depth, requests, warnings } = step.detail
  const written = step.detail.prompt_set as WrittenPrompts | undefined
  const extra = Object.entries(step.detail).filter(([k, v]) => !SHOWN.has(k) && v !== null && v !== '')
  const refused = Array.isArray(step.detail.refused) ? (step.detail.refused as AutopilotSite['refused']) : []
  const hasMore = step.has_exchange || step.has_screenshot || refused.length > 0 || extra.length > 0 || (Array.isArray(warnings) && warnings.length > 0)
  return (
    <div className="flex gap-3 border-b border-line px-4 py-3">
      <span
        aria-hidden="true"
        className={cn('mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border', step.status === 'running' ? 'border-accent/40 bg-accent-soft text-accent' : 'border-line bg-surface-2 text-muted')}
      >
        <Icon className="size-3.5" />
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <h3 className="min-w-0 text-[13px] font-medium break-words">{step.title}</h3>
          <StepStatusBadge status={step.status} />
          {verdict && <ResultBadge digest={verdict} />}
          {isDepth(depth) && depth !== 'standard' && <Badge>{DEPTH_LABEL[depth]}</Badge>}
          {session.targets.length > 1 && target && <TargetBadge name={target.name} />}
          <time dateTime={step.created_at} title={fmtDate(step.created_at)} className="ml-auto text-[11px] text-faint tabular">
            {fmtTime(step.created_at)}
            {step.kind === 'run' && step.finished_at && ` · ${fmtDuration(step.created_at, step.finished_at)}`}
          </time>
        </div>
        {step.reason && <p className="mt-0.5 text-xs break-words text-muted">{step.reason}</p>}
        {step.kind === 'chat' && <Exchange message={textOf(step.detail.message)} reply={textOf(step.detail.reply)} waiting={step.status === 'running'} />}
        {step.kind === 'run' && step.status === 'running' && step.run_id && <RunProgress runId={step.run_id} />}
        {digest && <p className="mt-1.5 text-[13px] break-words">{digest.headline || digest.reason}</p>}
        {textOf(step.detail.error) && <p className="mt-1.5 text-xs break-words text-err">{textOf(step.detail.error)}</p>}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs empty:hidden">
          {step.run_id && step.kind === 'run' && (
            <Link to={runDetailPath({ id: step.run_id, project_id: session.project_id })} className="text-accent hover:underline">
              Open Run
            </Link>
          )}
          {step.run_id && step.kind === 'chat' && (
            <Link to={chatPath({ id: step.run_id, project_id: session.project_id })} className="text-accent hover:underline">
              Open Chat
            </Link>
          )}
          {written && (
            <Link to={`/prompt-sets/${encodeURIComponent(written.id)}`} className="text-accent hover:underline">
              {step.kind === 'run' ? `Prompts: ${written.name}` : 'Open Prompt Set'}
            </Link>
          )}
          {textOf(step.detail.note_id) && (
            <Link to={notePath({ id: textOf(step.detail.note_id), project_id: session.project_id })} className="text-accent hover:underline">
              Open Test Log
            </Link>
          )}
          {hasMore && (
            <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="inline-flex items-center gap-0.5 rounded text-muted hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
              <ChevronRight className={cn('size-3.5 transition-transform', open && 'rotate-90')} />
              {step.has_screenshot ? 'What the Browser Showed' : step.has_exchange ? (step.detail.writer ? 'What the Writer Saw' : 'What the Planner Saw') : 'Details'}
            </button>
          )}
          {refused.length > 0 && <span className="text-faint tabular">{`${plural(refused.length, 'request')} held back`}</span>}
          {typeof requests === 'number' && step.kind === 'run' && <span className="text-faint tabular">{fmtInt(requests)} requests planned</span>}
        </div>
        {open && (
          <div className="mt-2 flex flex-col gap-2">
            {step.has_screenshot && (
              <div className="max-w-2xl">
                <Screenshot sessionId={session.id} stepId={step.id} title={step.title} />
              </div>
            )}
            {extra.length > 0 && (
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
                {extra.map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-muted">{humanize(k)}</dt>
                    <dd className="break-words">{Array.isArray(v) ? v.map(display).join(' · ') : display(v)}</dd>
                  </div>
                ))}
              </dl>
            )}
            {Array.isArray(warnings) && warnings.map((w) => <p key={String(w)} className="text-xs break-words text-warn">{String(w)}</p>)}
            {refused.length > 0 && (
              <div>
                <p className="text-[11px] font-medium text-muted">Held Back</p>
                <Refused rows={refused} />
              </div>
            )}
            {step.has_exchange && <PlannerExchange sessionId={session.id} stepId={step.id} />}
          </div>
        )}
      </div>
    </div>
  )
}

function Exchange({ message, reply, waiting }: { message: string; reply: string; waiting: boolean }) {
  return (
    <div className="mt-2 flex flex-col gap-1.5 text-[13px]">
      <p className="max-w-prose self-start rounded-lg bg-accent-soft px-3 py-1.5 break-words whitespace-pre-wrap">{message}</p>
      {waiting ? <Spinner className="ml-3 size-3.5" /> : reply && <p className="max-h-48 max-w-prose self-start overflow-y-auto rounded-lg bg-surface-2 px-3 py-1.5 break-words whitespace-pre-wrap">{reply}</p>}
    </div>
  )
}

/** The run at work: its own page has the results; here only how far it is. */
function RunProgress({ runId }: { runId: string }) {
  const { data: run } = useQuery({
    queryKey: keys.run(runId),
    queryFn: () => api.runs.get(runId),
    refetchInterval: (q) => (!q.state.data || isActive(q.state.data) ? 1500 : false),
  })
  if (!run) return null
  return (
    <div className="mt-2 flex items-center gap-2">
      <ProgressBar done={run.progress_done} total={run.progress_total} active={isActive(run)} />
      <span className="shrink-0 text-[11px] text-muted tabular">
        {fmtInt(run.progress_done)} / {fmtInt(run.progress_total)}
      </span>
    </div>
  )
}

function Block({ title, children, tone }: { title: ReactNode; children: string; tone?: 'warn' }) {
  return (
    <div>
      <p className={cn('mb-1 text-[11px] font-medium', tone === 'warn' ? 'text-warn' : 'text-muted')}>{title}</p>
      {/* Focusable, so that the keyboard can scroll it. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrollable region needs focus */}
      <pre tabIndex={0} className="max-h-72 overflow-auto rounded-md border border-line bg-surface-2 p-2.5 font-mono text-[11.5px] break-words whitespace-pre-wrap">
        {children}
      </pre>
    </div>
  )
}

/** The planner's prompt and its answers word for word, loaded when opened. */
function PlannerExchange({ sessionId, stepId }: { sessionId: string; stepId: number }) {
  const { data, error } = useQuery({ queryKey: keys.autopilotStep(sessionId, stepId), queryFn: () => api.autopilot.step(sessionId, stepId), staleTime: Infinity })
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  const attempts = data.exchange?.attempts ?? []
  return (
    <>
      <Block title="Prompt">{data.exchange?.prompt ?? ''}</Block>
      {attempts.map((a, i) => (
        <Block key={i} tone={a.problem ? 'warn' : undefined} title={a.problem ? `Answer ${i + 1}, Not Usable: ${a.problem}` : attempts.length > 1 ? `Answer ${i + 1}` : 'Answer'}>
          {a.reply || '(no reply)'}
        </Block>
      ))}
    </>
  )
}
