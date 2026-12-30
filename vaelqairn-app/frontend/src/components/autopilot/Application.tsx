import { useQueryClient } from '@tanstack/react-query'
import { Pencil } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../../api/client'
import { invalidateNotes, keys, useAutopilotSessions } from '../../api/hooks'
import type { AppModel, AutopilotSession, AutopilotSessionDetail } from '../../api/types'
import { sessionActive, withResponse } from '../../lib/autopilot'
import { autopilotPath } from '../../lib/paths'
import { errorMessage, fmtDate, isolate } from '../../lib/utils'
import { Button, Card, Checkbox, Dialog, Field, Input, LoadError, Textarea, useFeedback, useGuardedClose } from '../ui'
import { SiteInfo } from './BrowserPanel'

const FACTS = [
  ['purpose', 'Purpose'],
  ['audience', 'Audience'],
  ['language', 'Language'],
] as const

const LISTS = [
  ['roles', 'Roles'],
  ['data', 'Data'],
  ['tools', 'Tools'],
  ['trust_boundaries', 'Trust Boundaries'],
  ['assets', 'Assets'],
  ['rules', 'Its Rules'],
  ['open_questions', 'Open Questions'],
] as const

/** Corrects the description or takes it out of the report; both show up wherever the session does. */
function useDescribe() {
  const qc = useQueryClient()
  return async (session: Pick<AutopilotSession, 'id' | 'project_id'>, body: { application?: AppModel; in_report?: boolean }) => {
    const response = await api.autopilot.describe(session.id, body)
    qc.setQueryData<AutopilotSessionDetail>(keys.autopilotSession(session.id), (s) => withResponse(s, response))
    if (body.application) invalidateNotes(qc)
    // Awaited: the Report page's checkbox reads the list, and would jump back until it is fetched.
    await qc.invalidateQueries({ queryKey: keys.autopilotSessions(session.project_id) })
  }
}

function InReport({ session, label }: { session: AutopilotSession; label?: string }) {
  const describe = useDescribe()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState(false)
  const toggle = async (in_report: boolean) => {
    setBusy(true)
    try {
      await describe(session, { in_report })
    } catch (e) {
      toast(`Could not update the report: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }
  return <Checkbox checked={session.app_in_report} disabled={busy} onChange={(v) => void toggle(v)} label={label && <span className="text-xs">{label}</span>} ariaLabel={label ? undefined : `Describe “${isolate(session.app_model?.name || session.name)}” in the report`} />
}

/** What the browser found, and what the session takes the application to be. */
export function ApplicationPanel({ session }: { session: AutopilotSessionDetail }) {
  return (
    <div className="flex flex-col gap-4">
      <Model session={session} />
      {session.site && (
        <div className="border-t border-line pt-4">
          <SiteInfo site={session.site} />
        </div>
      )}
    </div>
  )
}

/** The planner wrote it, so it can be wrong. */
function Model({ session }: { session: AutopilotSessionDetail }) {
  const [editing, setEditing] = useState(false)
  const m = session.app_model
  if (!m) {
    const coming = sessionActive(session) || session.status === 'interrupted'
    return <p className="text-[13px] text-muted">{coming ? 'Described in the Understand phase, from the profile and a conversation with the assistant.' : 'The session ended before it described the application.'}</p>
  }
  const source = session.app_corrected ? 'Corrected by you.' : session.rules_only ? 'Taken from the profile.' : 'Written by the planner from what the session saw.'
  return (
    <div className="flex flex-col gap-3 text-[13px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <InReport session={session} label="In Report" />
        <Button size="xs" icon={<Pencil className="size-3" />} onClick={() => setEditing(true)}>
          Edit
        </Button>
      </div>
      {m.name && <p className="font-medium break-words">{m.name}</p>}
      {FACTS.filter(([key]) => m[key]).map(([key, label]) => (
        <div key={key}>
          <p className="text-[11px] font-medium text-faint">{label}</p>
          <p className="break-words">{m[key]}</p>
        </div>
      ))}
      {LISTS.filter(([key]) => m[key].length > 0).map(([key, label]) => (
        <div key={key}>
          <p className="text-[11px] font-medium text-faint">{label}</p>
          <ul className="list-disc pl-4">
            {m[key].map((x, i) => (
              <li key={i} className="break-words">
                {x}
              </li>
            ))}
          </ul>
        </div>
      ))}
      <p className="text-xs text-muted">
        {source} {session.app_in_report ? 'The project’s report describes the application with it.' : 'The project’s report leaves it out.'}
      </p>
      {editing && <EditApplication session={session} model={m} onClose={() => setEditing(false)} />}
    </div>
  )
}

const lines = (text: string) =>
  text
    .split('\n')
    .map((x) => x.trim())
    .filter(Boolean)

/** One field per part of the description; a list has one entry per line. */
function EditApplication({ session, model, onClose }: { session: AutopilotSession; model: AppModel; onClose: () => void }) {
  const describe = useDescribe()
  const [facts, setFacts] = useState({ name: model.name, purpose: model.purpose, audience: model.audience, language: model.language })
  const [lists, setLists] = useState(() => Object.fromEntries(LISTS.map(([key]) => [key, model[key].join('\n')])) as Record<(typeof LISTS)[number][0], string>)
  const [dirty, setDirty] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const requestClose = useGuardedClose((open) => !open && onClose(), dirty)
  const save = async () => {
    setBusy(true)
    setProblem('')
    try {
      const parts = Object.fromEntries(LISTS.map(([key]) => [key, lines(lists[key])])) as Record<(typeof LISTS)[number][0], string[]>
      await describe(session, { application: { ...facts, ...parts } })
      onClose()
    } catch (e) {
      setProblem(errorMessage(e))
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Edit the Application"
      description="Printed in the project's report while In Report is ticked. A session at work plans with it from now on."
      dirty={dirty}
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button type="submit" form="edit-application" variant="primary" loading={busy}>
            Save
          </Button>
        </>
      }
    >
      <form
        id="edit-application"
        className="flex flex-col gap-3"
        onChange={() => setDirty(true)}
        onSubmit={(e) => {
          e.preventDefault()
          if (!busy) void save()
        }}
      >
        <Field label="Name">
          <Input value={facts.name} maxLength={2000} onChange={(e) => setFacts({ ...facts, name: e.target.value })} />
        </Field>
        <Field label="Purpose">
          <Textarea rows={2} value={facts.purpose} maxLength={2000} onChange={(e) => setFacts({ ...facts, purpose: e.target.value })} />
        </Field>
        <Field label="Audience">
          <Input value={facts.audience} maxLength={2000} onChange={(e) => setFacts({ ...facts, audience: e.target.value })} />
        </Field>
        <Field label="Language">
          <Input value={facts.language} maxLength={60} onChange={(e) => setFacts({ ...facts, language: e.target.value })} />
        </Field>
        {LISTS.map(([key, label], i) => (
          <Field key={key} label={label} help={i === 0 ? 'One entry per line, here and below.' : undefined}>
            <Textarea rows={Math.min(8, Math.max(2, lists[key].split('\n').length))} value={lists[key]} onChange={(e) => setLists({ ...lists, [key]: e.target.value })} />
          </Field>
        ))}
        {problem && (
          <p role="alert" className="text-[13px] text-err">
            {problem}
          </p>
        )}
      </form>
    </Dialog>
  )
}

/** On the Report page: which descriptions the report prints. */
export function ReportApplications({ projectId }: { projectId: string }) {
  const { data: sessions = [], error } = useAutopilotSessions(projectId)
  const described = sessions.filter((s) => s.app_model)
  if (!described.length && !error) return null
  return (
    <Card title="The Application" subtitle="Autopilot's description: purpose, audience, roles, data and tools. Printed after the summary." bodyClassName="flex flex-col gap-1.5">
      <LoadError what="application descriptions" error={error} />
      {described.map((s) => (
        <div key={s.id} className="flex items-center gap-2">
          <InReport session={s} />
          <div className="min-w-0 flex-1">
            <Link to={`${autopilotPath(s)}?tab=application`} className="block truncate text-[13px] hover:text-accent" title="Read or correct the description">
              {s.app_model?.name || s.name}
            </Link>
            {/* Several sessions can describe an application of the same name. */}
            <p className="truncate text-[11px] text-faint">
              {s.name} · {fmtDate(s.created_at)}
            </p>
          </div>
          <span className="shrink-0 text-xs text-muted">{s.app_corrected ? 'Corrected' : 'Not Corrected'}</span>
        </div>
      ))}
    </Card>
  )
}
