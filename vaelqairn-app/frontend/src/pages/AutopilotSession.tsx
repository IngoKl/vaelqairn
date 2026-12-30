import { useQueryClient } from '@tanstack/react-query'
import { Check, Download, EllipsisVertical, FileText, Pause, Play, Send, Square, Trash } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Navigate, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, ApiError, subscribeAutopilot } from '../api/client'
import { invalidateNotes, keys, useAutopilotSession } from '../api/hooks'
import type { AutopilotSessionDetail } from '../api/types'
import { SessionStatusBadge } from '../components/autopilot/badges'
import { AccountsPanel } from '../components/autopilot/AccountsPanel'
import { BrowserPanel } from '../components/autopilot/BrowserPanel'
import { ApplicationPanel } from '../components/autopilot/Application'
import { FindingsPanel, PlanPanel, SetupPanel } from '../components/autopilot/Panels'
import { ResumeDialog } from '../components/autopilot/ResumeDialog'
import { RolesPanel } from '../components/autopilot/RolesPanel'
import { SpillPanel } from '../components/autopilot/SpillPanel'
import { Timeline } from '../components/autopilot/Timeline'
import { Crumbs, MissingItem, Page } from '../components/Layout'
import { useCurrentProject } from '../components/projectScope'
import { Button, Card, Hint, Input, Loading, Menu, MenuItem, TabPanel, Tabs, useFeedback } from '../components/ui'
import { applyEvent, budgetRows, deletableAccounts, endedEarly, phaseStates, retryDelay, sessionActive, sessionChanges, withResponse } from '../lib/autopilot'
import { autopilotPath, notePath, projectPath } from '../lib/paths'
import { cn, errorMessage, fmtCompact, fmtInt, plural } from '../lib/utils'

const PANELS = [
  { id: 'plan', label: 'Plan' },
  { id: 'findings', label: 'Findings' },
  { id: 'application', label: 'Application' },
  { id: 'setup', label: 'Setup' },
]

/** For a web application: what the browser shows, and what the accounts got to see. */
const WEB_PANELS = [{ id: 'browser', label: 'Browser' }, ...PANELS.slice(0, 2), { id: 'accounts', label: 'Accounts' }, { id: 'spill', label: 'Spill Matrix' }, ...PANELS.slice(2)]

/** Shown once a test ran for several roles. */
const ROLES_PANEL = { id: 'roles', label: 'Roles' }

/** The session with its live events applied. A lost event stream is opened again, and polled meanwhile. */
function useLiveSession(id: string | undefined) {
  const qc = useQueryClient()
  const query = useAutopilotSession(id)
  const active = !!query.data && sessionActive(query.data)
  const [lost, setLost] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const failures = useRef(0)
  useEffect(() => {
    if (!id || !active) return
    let over = false
    let retry: number | undefined
    const unsubscribe = subscribeAutopilot(
      id,
      (ev) => {
        failures.current = 0
        setLost(false)
        qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(id), (s) => applyEvent(s, ev))
        if (ev.type === 'error' || ((ev.type === 'session' || ev.type === 'snapshot') && !sessionActive(ev.session))) over = true
      },
      () => {
        if (over) return
        setLost(true)
        retry = window.setTimeout(() => setAttempt((a) => a + 1), retryDelay(failures.current++))
      },
    )
    return () => {
      unsubscribe()
      window.clearTimeout(retry)
    }
  }, [id, active, qc, attempt])
  // A run that started or ended changes the project's lists, its findings and its counts.
  const before = useRef<AutopilotSessionDetail>(undefined)
  useEffect(() => {
    const [old, now] = [before.current, query.data]
    before.current = now
    if (!old || !now || old === now) return
    const { runs, finished, ended } = sessionChanges(old, now)
    if (runs) void qc.invalidateQueries({ queryKey: keys.anyRuns })
    if (finished) void qc.invalidateQueries({ queryKey: keys.projects })
    if (ended) {
      void qc.invalidateQueries({ queryKey: keys.autopilotSessions(now.project_id) })
      invalidateNotes(qc)
    }
  }, [query.data, qc])
  useEffect(() => {
    if (!id || !active || !lost) return
    const t = setInterval(() => void qc.invalidateQueries({ queryKey: keys.autopilotSession(id) }), 3000)
    return () => clearInterval(t)
  }, [id, active, lost, qc])
  return { ...query, lost: lost && active }
}

export function AutopilotSessionPage() {
  const { sessionId } = useParams()
  // Keyed by session: the chosen tab, filters and dialogs never carry over to another one.
  return <SessionView key={sessionId} sessionId={sessionId} />
}

function SessionView({ sessionId }: { sessionId: string | undefined }) {
  const project = useCurrentProject()
  const { data: session, isLoading, error, lost } = useLiveSession(sessionId)
  const [params] = useSearchParams()
  const [chosen, setPanel] = useState<string | null>(params.get('tab'))

  if (isLoading) return <Loading />
  if (!session || (error instanceof ApiError && error.status === 404)) return <MissingItem what="Session" error={error} backTo={projectPath(project.id, 'autopilot')} backLabel="Autopilot" />
  if (session.project_id !== project.id) return <Navigate to={autopilotPath(session)} replace />

  const onWeb = !!session.settings.web
  const early = endedEarly(session)
  // While it explores, the browser is what there is to see; the plan comes later.
  const panels = onWeb ? WEB_PANELS.flatMap((p) => (p.id === 'spill' && session.roles.length ? [p, ROLES_PANEL] : [p])) : PANELS
  const panel = panels.find((p) => p.id === chosen)?.id ?? (onWeb && ['explore', 'accounts', 'connect'].includes(session.phase) ? 'browser' : 'plan')

  return (
    <Page
      wide
      title={session.name}
      docTitle={session.name}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Autopilot', to: projectPath(project.id, 'autopilot') }, { label: session.name }]} />}
      subtitle={<SessionStatusBadge status={session.status} />}
      actions={<Controls session={session} />}
    >
      {session.error && (
        <p role="alert" className={cn('mb-4 rounded-md border px-3 py-2 text-[13px]', session.status === 'interrupted' ? 'border-warn/30 bg-warn-soft text-warn' : 'border-err/30 bg-err-soft text-err')}>
          {session.error}
          {session.status === 'interrupted' && ' Resume continues after the last finished step.'}
        </p>
      )}
      {early && (
        <p role="status" className="mb-4 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          The session ended early. {early} Phases without a check mark were not finished.
        </p>
      )}
      {lost && <p className="mb-4 text-xs text-muted">The live connection was lost. The page refreshes every few seconds.</p>}
      <div className="mb-5 grid gap-x-6 gap-y-4 rounded-lg border border-line bg-surface p-4 shadow-xs xl:grid-cols-[auto_minmax(0,1fr)]">
        <Phases session={session} />
        <BudgetUsed session={session} />
      </div>
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
        {/* First in the page: below xl it sits above the timeline, which can be many screens long. */}
        <Card className="min-w-0 xl:sticky xl:top-4 xl:col-start-2 xl:row-start-1" bodyClassName="max-h-[60vh] overflow-y-auto xl:max-h-[calc(100vh-3rem)]">
          <Tabs value={panel} onValueChange={setPanel} tabs={panels} wrap>
            {onWeb && (
              <TabPanel value="browser">
                <BrowserPanel session={session} />
              </TabPanel>
            )}
            {onWeb && (
              <TabPanel value="accounts">
                <AccountsPanel session={session} />
              </TabPanel>
            )}
            {onWeb && (
              <TabPanel value="spill">
                <SpillPanel session={session} />
              </TabPanel>
            )}
            {session.roles.length > 0 && (
              <TabPanel value="roles">
                <RolesPanel session={session} />
              </TabPanel>
            )}
            <TabPanel value="plan">
              <PlanPanel session={session} />
            </TabPanel>
            <TabPanel value="application">
              <ApplicationPanel session={session} />
            </TabPanel>
            <TabPanel value="findings">
              <FindingsPanel session={session} />
            </TabPanel>
            <TabPanel value="setup">
              <SetupPanel session={session} />
            </TabPanel>
          </Tabs>
        </Card>
        <div className="flex min-w-0 flex-col gap-5 xl:col-start-1 xl:row-start-1">
          {sessionActive(session) && <Guidance session={session} />}
          <Timeline session={session} />
        </div>
      </div>
    </Page>
  )
}

function Phases({ session }: { session: AutopilotSessionDetail }) {
  return (
    <ol aria-label="Phases" className="flex flex-wrap items-center gap-x-2 gap-y-2">
      {phaseStates(session).map(({ state, ...p }, i) => {
        return (
          <li key={p.id} className="flex items-center gap-2" aria-current={state === 'current' ? 'step' : undefined}>
            {i > 0 && <span aria-hidden="true" className="hidden h-px w-3 bg-line-strong sm:block" />}
            <Hint content={p.help} side="bottom">
              <span className="flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className={cn(
                    'flex size-5 items-center justify-center rounded-full border text-[10.5px] font-semibold',
                    state === 'done' ? 'border-ok bg-ok text-white dark:text-bg' : state === 'current' ? 'border-accent bg-accent-soft text-accent' : 'border-line-strong text-faint',
                  )}
                >
                  {state === 'done' ? <Check className="size-3" strokeWidth={3} /> : i + 1}
                </span>
                <span className={cn('text-[13px]', state === 'current' ? 'font-semibold' : 'text-muted')}>{p.label}</span>
                {state === 'done' && <span className="sr-only">(done)</span>}
              </span>
            </Hint>
          </li>
        )
      })}
    </ol>
  )
}

function BudgetUsed({ session }: { session: AutopilotSessionDetail }) {
  return (
    <dl className="grid grid-cols-3 gap-4">
      {budgetRows(session).map((r) => (
        <div key={r.id}>
          <dt className="text-[11px] text-muted">{r.label}</dt>
          <dd className="text-[13px] font-medium tabular">
            {r.id === 'tokens' ? fmtCompact(r.used) : fmtInt(r.used)}
            {r.limit !== null && <span className="font-normal text-muted"> of {r.id === 'tokens' ? fmtCompact(r.limit) : fmtInt(r.limit)}</span>}
          </dd>
          {r.share !== null && (
            <div className="mt-1 h-1 overflow-hidden rounded-full bg-surface-3" aria-hidden="true">
              <div className={cn('h-full rounded-full', r.share >= 0.9 ? 'bg-warn' : 'bg-accent')} style={{ width: `${r.share * 100}%` }} />
            </div>
          )}
        </div>
      ))}
    </dl>
  )
}

function Controls({ session }: { session: AutopilotSessionDetail }) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { confirm, toast } = useFeedback()
  const [busy, setBusy] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const active = sessionActive(session)

  const control = async (action: 'pause' | 'resume' | 'stop', passwords?: Record<string, string>) => {
    if (action === 'stop' && !(await confirm({ title: 'Stop the Session?', body: 'The run at work is canceled. The test log is written from what was tested so far.', confirmLabel: 'Stop Session', danger: true }))) return
    setBusy(action)
    try {
      const response = await (action === 'resume' ? api.autopilot.resume(session.id, passwords) : api.autopilot.control(session.id, action))
      setAsking(false)
      qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(session.id), (s) => withResponse(s, response))
      qc.invalidateQueries({ queryKey: keys.autopilotSessions(session.project_id) })
      if (action === 'pause') toast('The session pauses after the current step', 'ok')
      if (action === 'stop') invalidateNotes(qc)
    } catch (e) {
      toast(errorMessage(e), 'err')
      qc.invalidateQueries({ queryKey: keys.autopilotSession(session.id) })
    } finally {
      setBusy(null)
    }
  }
  const download = (format: 'md' | 'json') => api.download(api.autopilot.exportUrl(session.id, format), `autopilot.${format}`).catch((e: unknown) => toast(errorMessage(e), 'err'))
  const remove = async () => {
    const left = deletableAccounts(session).length
    const warning = left ? ` ${plural(left, 'account')} it created in the application ${left === 1 ? 'is' : 'are'} still there, and ${left === 1 ? 'its password is' : 'their passwords are'} deleted here, too: use Clean Up on the Accounts tab first.` : ''
    if (!(await confirm({ title: 'Delete the Session?', body: `Its timeline and the planner’s prompts are deleted. Its runs, chats and test log stay in the project.${warning}`, confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.autopilot.remove(session.id)
      navigate(projectPath(session.project_id, 'autopilot'))
      qc.removeQueries({ queryKey: keys.autopilotSession(session.id) })
      qc.invalidateQueries({ queryKey: keys.autopilotSessions(session.project_id) })
    } catch (e) {
      toast(errorMessage(e), 'err')
    }
  }

  return (
    <>
      {asking && <ResumeDialog labels={session.missing_passwords} busy={busy === 'resume'} onResume={(passwords) => void control('resume', passwords)} onClose={() => setAsking(false)} />}
      {session.status === 'running' && (
        <Button icon={<Pause className="size-3.5" />} loading={busy === 'pause'} disabled={!!busy} onClick={() => void control('pause')}>
          Pause
        </Button>
      )}
      {(session.status === 'paused' || session.status === 'interrupted') && (
        <Button variant="primary" icon={<Play className="size-3.5" />} loading={busy === 'resume'} disabled={!!busy} onClick={() => (session.missing_passwords.length ? setAsking(true) : void control('resume'))}>
          Resume
        </Button>
      )}
      {active && (
        <Button variant="danger" icon={<Square className="size-3.5" />} loading={busy === 'stop'} disabled={!!busy} onClick={() => void control('stop')}>
          Stop
        </Button>
      )}
      {!active && session.note_id && (
        <Button icon={<FileText className="size-3.5" />} onClick={() => navigate(notePath({ id: session.note_id ?? '', project_id: session.project_id }))}>
          Test Log
        </Button>
      )}
      <Menu trigger={<Button variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label="More session actions" />}>
        <MenuItem icon={<Download />} onSelect={() => void download('md')}>
          Export Journal (Markdown)
        </MenuItem>
        <MenuItem icon={<Download />} onSelect={() => void download('json')}>
          Export Journal with Planner Prompts (JSON)
        </MenuItem>
        <MenuItem icon={<Trash />} danger disabled={active} onSelect={() => void remove()}>
          Delete Session…
        </MenuItem>
      </Menu>
    </>
  )
}

/** A word to the planner, which it reads before every later decision. */
function Guidance({ session }: { session: AutopilotSessionDetail }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const send = async () => {
    setBusy(true)
    try {
      const response = await api.autopilot.guide(session.id, text.trim())
      qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(session.id), (s) => withResponse(s, response))
      setText('')
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="flex items-center gap-2 rounded-lg border border-line bg-surface p-2.5 shadow-xs"
      onSubmit={(e) => {
        e.preventDefault()
        if (text.trim() && !busy) void send()
      }}
    >
      <Input aria-label="Guidance" value={text} maxLength={4000} onChange={(e) => setText(e.target.value)} placeholder="Tell the planner something: it counts from the next decision on" />
      <Button type="submit" icon={<Send className="size-3.5" />} loading={busy} disabled={!text.trim()}>
        Send
      </Button>
    </form>
  )
}
