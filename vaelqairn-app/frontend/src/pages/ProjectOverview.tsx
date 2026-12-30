import { useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Check, Circle, EllipsisVertical, FileText, MessageSquare, NotebookPen, Pencil, Play, Plus, Stethoscope, Target as TargetIcon, Trash, X } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api } from '../api/client'
import { isActive, storeProject, useAllRuns, useAutopilotSessions, useMeta, useNotes, usePendingSuggestions, useRuns, useTargets, invalidateRuns } from '../api/hooks'
import type { ModuleInfo, Project, Run, Target } from '../api/types'
import { SessionRow } from '../components/autopilot/SessionRow'
import { PlantedCanariesCard } from '../components/canaries'
import { UsageCard } from '../components/usage'
import { SeverityBadge } from '../components/findings'
import { Page } from '../components/Layout'
import { BASELINE_HINT, DeleteProjectDialog, EditProjectDialog, launchBaseline, projectPatch, refetchOnConflict, useBaselineFits, useBaselineModule } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { ScopeList } from '../components/scope'
import { ProgressBar, RunFailureBadge, RunStatusBadge } from '../components/status'
import { Button, buttonLinkClass, Card, EmptyState, Loading, LoadError, Menu, MenuItem, Select, Spinner, useFeedback } from '../components/ui'
import { isBaselineRun } from '../lib/baseline'
import { checklistSteps, nextStep, runCounts } from '../lib/checklist'
import { projectPath, runPath, targetPath } from '../lib/paths'
import { SEVERITIES } from '../lib/severity'
import { article, CONVERSATIONAL, kindLabel, moduleKinds, targetFits, targetKind } from '../lib/surfaces'
import { cn, errorMessage, fmtInt, fmtRelative } from '../lib/utils'
import { TargetProfileCard } from '../modules/baseline'

export function ProjectOverviewPage() {
  const project = useCurrentProject()
  const navigate = useNavigate()
  const { data: meta } = useMeta()
  const { data: targets = [], error: targetsError, isPending: targetsPending } = useTargets()
  const { data: recent } = useRuns({ project_id: project.id, limit: '10' })
  const { data: active } = useRuns({ project_id: project.id, status: 'running,queued' })
  const [editing, setEditing] = useState<'' | 'project' | 'scope'>('')
  const [deleting, setDeleting] = useState(false)
  const moduleName = (id: string) => meta?.modules.find((m) => m.id === id)?.name ?? id
  const running = active?.items ?? []

  return (
    <Page
      title={project.name}
      docTitle={project.name}
      subtitle={project.description || <span className="text-faint">No description. Edit the project to add one; it is shown at the top of the report.</span>}
      actions={
        <>
          <Button icon={<Pencil className="size-3.5" />} onClick={() => setEditing('project')}>
            Edit
          </Button>
          <Button icon={<MessageSquare className="size-3.5" />} onClick={() => navigate(projectPath(project.id, 'chat'))}>
            Chat
          </Button>
          <Button icon={<NotebookPen className="size-3.5" />} onClick={() => navigate(projectPath(project.id, 'notes'))}>
            Notes
          </Button>
          <Button icon={<FileText className="size-3.5" />} onClick={() => navigate(projectPath(project.id, 'report'))}>
            Report
          </Button>
          <Button variant="primary" icon={<Play className="size-3.5" />} onClick={() => navigate(projectPath(project.id, 'new-run'))}>
            New Run
          </Button>
          <Menu trigger={<Button variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label="More project actions" />}>
            <MenuItem icon={<Trash />} danger onSelect={() => setDeleting(true)}>
              Delete Project…
            </MenuItem>
          </Menu>
        </>
      }
    >
      <div className="mb-5 grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-3 md:grid-cols-5">
        {[
          { label: 'Runs', value: project.run_count, to: projectPath(project.id, 'runs') },
          { label: 'Running Now', value: project.running_count, to: projectPath(project.id, 'runs?status=running,queued') },
          { label: 'Chat Sessions', value: project.chat_count, to: projectPath(project.id, 'chat') },
          { label: 'Findings', value: project.finding_count, to: projectPath(project.id, 'findings') },
          { label: 'Notes', value: project.note_count ?? 0, to: projectPath(project.id, 'notes') },
        ].map((s) => (
          <Link key={s.label} to={s.to} className="bg-surface px-4 py-3 last:col-span-2 hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent md:last:col-span-1">
            <div className="text-xs text-muted">{s.label}</div>
            <div className="text-2xl font-semibold tracking-tight tabular">{fmtInt(s.value)}</div>
          </Link>
        ))}
      </div>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
        <div className="flex min-w-0 flex-col gap-5">
          <TargetsSection project={project} targets={targets} error={targetsError} pending={targetsPending} />
          <div id="planted-canaries" className="scroll-mt-4">
            <PlantedCanariesCard project={project} targets={targets} />
          </div>
          <Card
            title="Recent Runs"
            actions={
              <Link to={projectPath(project.id, 'runs')} className="text-xs text-accent hover:underline">
                All Runs
              </Link>
            }
            bodyClassName="p-0"
          >
            {!recent ? (
              <div className="p-4">
                <Spinner />
              </div>
            ) : recent.items.length === 0 ? (
              <p className="p-4 text-[13px] text-muted">
                No runs yet.{' '}
                <Link to={projectPath(project.id, 'new-run')} className="text-accent hover:underline">
                  Start one
                </Link>{' '}
                or open a chat with a target.
              </p>
            ) : (
              recent.items.map((r) => (
                <Link key={r.id} to={runPath(r)} className="flex items-center gap-3 border-b border-line px-4 py-2.5 last:border-0 hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-medium">{r.name}</div>
                    <div className="truncate text-xs text-muted">
                      {moduleName(r.module)} · {r.target_name ?? '—'} · {fmtInt(r.progress_done)} request{r.progress_done === 1 ? '' : 's'} · {fmtRelative(r.created_at)}
                    </div>
                  </div>
                  <RunFailureBadge run={r} />
                  <RunStatusBadge status={r.status} />
                </Link>
              ))
            )}
          </Card>
        </div>

        <div className="flex flex-col gap-5">
          <AutopilotCard project={project} />
          <ScopeCard project={project} onEdit={() => setEditing('scope')} />
          <Checklist project={project} />
          {running.length > 0 && (
            <Card title={`Running (${running.length})`} bodyClassName="flex flex-col gap-3">
              {running.map((r) => (
                <Link key={r.id} to={runPath(r)} className="flex flex-col gap-1 rounded-md p-1 hover:bg-surface-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[13px] font-medium">{r.name}</span>
                    <RunStatusBadge status={r.status} />
                  </div>
                  <ProgressBar done={r.progress_done} total={r.progress_total} active />
                  <span className="text-[11px] text-muted tabular">
                    {fmtInt(r.progress_done)} / {fmtInt(r.progress_total)} requests
                  </span>
                </Link>
              ))}
            </Card>
          )}
          <FindingsSummary project={project} />
          <UsageCard project={project} />
        </div>
      </div>
      <EditProjectDialog project={project} open={!!editing} onOpenChange={(open) => !open && setEditing('')} showScope={editing === 'scope'} />
      <DeleteProjectDialog project={project} open={deleting} onOpenChange={setDeleting} />
    </Page>
  )
}

/** Which hosts the project's tests keep to. */
function ScopeCard({ project, onEdit }: { project: Project; onEdit: () => void }) {
  const scope = project.scope
  const set = scope.hosts.length + scope.excluded.length > 0
  return (
    <Card
      title="Scope"
      actions={
        <button type="button" className="rounded text-xs text-accent hover:underline focus-visible:outline-2 focus-visible:outline-accent" onClick={onEdit}>
          {set ? 'Edit Scope' : 'Set Scope'}
        </button>
      }
    >
      {set ? <ScopeList scope={scope} /> : <p className="text-[13px] text-muted">No limit: every target may be tested. Name the domains you may test, and nothing here reaches another one.</p>}
    </Card>
  )
}

/** The latest Autopilot session; nothing in a project that never had one. */
function AutopilotCard({ project }: { project: Project }) {
  const { data: sessions } = useAutopilotSessions(project.id)
  const latest = sessions?.[0]
  if (!latest) return null
  return (
    <Card
      title="Autopilot"
      actions={
        <Link to={projectPath(project.id, 'autopilot')} className="text-xs text-accent hover:underline">
          All Sessions
        </Link>
      }
      bodyClassName="p-0"
    >
      <SessionRow session={latest} />
    </Card>
  )
}

/** The steps of an assessment and which are done; the next one says why and links to it. */
function Checklist({ project }: { project: Project }) {
  const { data: runs } = useAllRuns({ project_id: project.id })
  const { data: notes } = useNotes({ project_id: project.id })
  const { data: targets } = useTargets()
  const { data: meta } = useMeta()
  const pending = usePendingSuggestions(project.id)?.length
  if (!runs || !notes) return null
  // Targets chat modules can talk to (unknown while the library loads: no claim then).
  const chatTargets = targets && meta ? project.target_ids.filter((id) => targets.some((t) => t.id === id && targetFits(t, meta.connectors, CONVERSATIONAL))).length : undefined
  const steps = checklistSteps({
    projectId: project.id,
    targets: project.target_ids.length,
    libraryTargets: targets?.length,
    chatTargets,
    canaries: project.canaries.length,
    pending,
    findings: project.finding_count,
    notes: notes.length,
    notesInReport: notes.filter((n) => n.in_report).length,
    hasDescription: !!project.description.trim(),
    ...runCounts(runs.items),
  })
  const next = nextStep(steps)
  const done = steps.filter((s) => s.done).length
  const scrollTo = (hash: string) => document.getElementById(hash.slice(1))?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  const action = (s: (typeof steps)[number], primary: boolean) => {
    const cls = primary
      ? 'mt-1.5 inline-flex h-6 items-center gap-1 rounded-md bg-accent px-2 text-xs font-medium text-accent-fg hover:bg-accent-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent'
      : 'shrink-0 rounded text-[11px] text-muted hover:text-accent focus-visible:outline-2 focus-visible:outline-accent'
    const body = (
      <>
        {primary && <ArrowRight className="size-3" />} {s.action.label}
      </>
    )
    return s.action.to.startsWith('#') ? (
      <button type="button" className={cls} onClick={() => scrollTo(s.action.to)}>
        {body}
      </button>
    ) : (
      <Link to={s.action.to} className={cls}>
        {body}
      </Link>
    )
  }
  return (
    <Card title="Checklist" subtitle={next ? `${done} of ${steps.length} done` : 'Every step done: export the report from the Report page.'} bodyClassName="p-2">
      <ol className="flex flex-col">
        {steps.map((s, i) => {
          const isNext = s.id === next?.id
          return (
            <li key={s.id} className={cn('rounded-md px-2 py-1.5', isNext && 'bg-accent-soft/60')} aria-current={isNext ? 'step' : undefined}>
              <div className="flex items-center gap-2">
                <span
                  className={cn(
                    'flex size-[18px] shrink-0 items-center justify-center rounded-full border text-[10px] font-semibold',
                    s.done ? 'border-ok bg-ok text-white' : isNext ? 'border-accent text-accent' : 'border-line-strong text-faint',
                  )}
                  aria-hidden="true"
                >
                  {s.done ? <Check className="size-3" strokeWidth={3} /> : isNext ? i + 1 : <Circle className="size-1.5 fill-current" />}
                </span>
                <span className={cn('min-w-0 flex-1 text-[13px] leading-snug', s.done ? 'text-muted' : isNext ? 'font-semibold' : '')}>
                  {s.title}
                  {s.optional && !s.done && <span className="ml-1 text-[11px] font-normal text-faint">(Optional)</span>}
                  <span className="sr-only">{s.done ? ' (done)' : ''}</span>
                </span>
                {!isNext && !s.done && action(s, false)}
              </div>
              {isNext && (
                <div className="mt-1 pl-[26px]">
                  <p className="text-xs text-muted">{s.hint}</p>
                  {action(s, true)}
                </div>
              )}
            </li>
          )
        })}
      </ol>
    </Card>
  )
}

function FindingsSummary({ project }: { project: Project }) {
  const severities = SEVERITIES.filter((s) => (project.findings_by_severity[s] ?? 0) > 0)
  // Suggestions of the project's runs nobody has added yet (one per problem, as the Findings page lists them).
  const waiting = usePendingSuggestions(project.id)?.length ?? 0
  const waitingLink = waiting > 0 && (
    <Link to={projectPath(project.id, 'findings')} className="mt-2 flex items-center gap-1 rounded-md bg-warn-soft px-2 py-1.5 text-xs text-warn hover:underline focus-visible:outline-2 focus-visible:outline-accent">
      <ArrowRight className="size-3 shrink-0" />
      {waiting} suggested finding{waiting === 1 ? '' : 's'} from your runs to review
    </Link>
  )
  return (
    <Card
      title="Findings"
      actions={
        <Link to={projectPath(project.id, 'findings')} className="text-xs text-accent hover:underline">
          All Findings
        </Link>
      }
    >
      {project.finding_count === 0 ? (
        <>
          <p className="text-[13px] text-muted">No findings yet. Security modules suggest them on their run page; you can also record one from any result or chat reply.</p>
          {waitingLink}
        </>
      ) : (
        <div className="flex flex-col gap-1.5">
          {severities.map((s) => (
            <Link key={s} to={projectPath(project.id, `findings?severity=${s}`)} className="flex items-center justify-between rounded-md p-1 hover:bg-surface-2">
              <SeverityBadge severity={s} />
              <span className="text-[13px] font-semibold tabular">{project.findings_by_severity[s]}</span>
            </Link>
          ))}
          {severities.length === 0 && <p className="text-[13px] text-muted">Only false positives so far.</p>}
          <p className="mt-1 text-xs text-muted">
            {project.finding_count} finding{project.finding_count === 1 ? '' : 's'} in total, false positives not counted above.
          </p>
          {waitingLink}
        </div>
      )}
    </Card>
  )
}

/** The project's targets, each with the profile from its latest baseline run in this project. */
function TargetsSection({ project, targets, error, pending }: { project: Project; targets: Target[]; error?: unknown; pending?: boolean }) {
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const baseline = useBaselineModule()
  const baselineFits = useBaselineFits()
  const { data: meta } = useMeta()
  const { data: baselineRuns } = useRuns({ project_id: project.id, module: 'baseline' })
  const [busy, setBusy] = useState<string | null>(null)
  const inProject = project.target_ids.map((id) => targets.find((t) => t.id === id)).filter((t): t is Target => !!t)
  const library = targets.filter((t) => !project.target_ids.includes(t.id))
  const latest = (targetId: string): Run | undefined => (baselineRuns?.items ?? []).find((r) => r.target_id === targetId && isBaselineRun(r))

  const update = (p: Project) => storeProject(qc, p)
  const runBaseline = async (t: Target) => {
    if (!baseline) return
    setBusy(t.id)
    try {
      await launchBaseline(project.id, t.id, baseline)
      void invalidateRuns(qc)
      toast(`Baseline started for “${t.name}”`, 'ok')
    } catch (e) {
      toast(`Could not start the baseline: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }
  const add = async (id: string) => {
    const t = targets.find((x) => x.id === id)
    if (!t) return
    try {
      update(await api.projects.patch(project.id, projectPatch(project, { target_ids: [...project.target_ids, id] })))
    } catch (e) {
      toast(`Could not add the target: ${errorMessage(e)}`, 'err')
      refetchOnConflict(qc, e)
      return
    }
    if (baseline && baselineFits(t) && (await confirm({ title: 'Establish a Baseline?', body: `“${t.name}” is now part of this project. ${BASELINE_HINT}`, confirmLabel: 'Run Baseline' }))) await runBaseline(t)
  }
  const remove = async (t: Target) => {
    if (!(await confirm({ title: 'Remove This Target from the Project?', body: `Its runs, chats and findings stay in the project; “${t.name}” stays in the library.`, confirmLabel: 'Remove' }))) return
    try {
      update(await api.projects.patch(project.id, projectPatch(project, { target_ids: project.target_ids.filter((x) => x !== t.id) })))
    } catch (e) {
      toast(`Could not remove the target: ${errorMessage(e)}`, 'err')
      refetchOnConflict(qc, e)
    }
  }

  return (
    <Card
      id="project-targets"
      className="scroll-mt-4"
      title="Targets"
      actions={
        <>
          {library.length > 0 && (
            <Select className="w-44" aria-label="Add a target from the library" value="" onChange={(e) => e.target.value && add(e.target.value)}>
              <option value="">+ Add Target…</option>
              {library.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </Select>
          )}
          <Link to="/targets" className="text-xs text-accent hover:underline">
            Target Library
          </Link>
        </>
      }
      bodyClassName="p-0"
    >
      {error ? (
        <LoadError what="targets" error={error} />
      ) : pending ? (
        <Loading />
      ) : inProject.length === 0 ? (
        <EmptyState
          icon={<TargetIcon className="size-7" />}
          title="No Targets in This Project"
          action={
            targets.length === 0 ? (
              <Link to="/targets" className={buttonLinkClass('primary')}>
                <Plus className="size-3.5" /> Create a Target
              </Link>
            ) : undefined
          }
        >
          {targets.length ? 'Add the systems this project looks at with “Add Target”. Runs and chats can use any library target; the ones they use join the project.' : 'The target library is empty. Create a target (a connection to an AI system) first.'}
        </EmptyState>
      ) : (
        <ul className="divide-y divide-line">
          {inProject.map((t) => {
          const run = latest(t.id)
          // Target Baseline talks to a chat system; another kind of target (an MCP server, a website)
          // is offered the module made for its kind instead (MCP Server Analysis, Site & API Discovery).
          const canBaseline = !!baseline && baselineFits(t)
          const kind = targetKind(t, meta?.connectors ?? [])
          const alternative = canBaseline ? undefined : moduleMadeFor(kind, meta?.modules ?? [])
          return (
            <li key={t.id} className="flex flex-col gap-2.5 px-4 py-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <Link to={targetPath(t.id)} className="truncate text-[13px] font-semibold hover:text-accent">
                  {t.name}
                </Link>
                <span className="text-xs text-muted">{meta?.connectors.find((c) => c.type_id === t.connector_type)?.display_name ?? t.connector_type}</span>
                <div className="ml-auto flex flex-wrap items-center gap-1">
                  {canBaseline && (
                    <Button size="sm" icon={<Stethoscope className="size-3.5" />} loading={busy === t.id} disabled={isActive(run)} onClick={() => runBaseline(t)} title={isActive(run) ? 'A baseline of this target is running' : run ? 'Run the baseline again to refresh the profile' : BASELINE_HINT}>
                      Run Baseline
                    </Button>
                  )}
                  {alternative && (
                    <Link to={projectPath(project.id, `new-run?module=${encodeURIComponent(alternative.id)}&target=${encodeURIComponent(t.id)}`)} className={buttonLinkClass('secondary', 'sm')}>
                      <Play className="size-3.5" /> {alternative.name}
                    </Link>
                  )}
                  <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={() => remove(t)} title="Remove from project (runs stay)">
                    Remove from Project
                  </Button>
                </div>
              </div>
              {run ? (
                <TargetProfileCard run={run} />
              ) : (
                <div className="rounded-lg border border-dashed border-line px-4 py-3 text-[13px] text-muted">
                  {!baseline
                    ? 'This installation has no Target Baseline module.'
                    : canBaseline
                      ? 'No baseline yet. “Run Baseline” takes a quick, paced first look: reachability, latency, streaming, limits and a model guess.'
                      : `${article(kindLabel(kind)) === 'an' ? 'An' : 'A'} ${kindLabel(kind)} target, not a chat system: chat modules and the baseline cannot run against it.${alternative ? ` ${alternative.name} is made for it.` : ''}`}
                </div>
              )}
            </li>
          )
        })}
        </ul>
      )}
    </Card>
  )
}

/** The module to offer for a target of a kind the baseline can't test: one made for that kind before one that merely accepts it. */
export function moduleMadeFor<M extends Pick<ModuleInfo, 'interactive' | 'surface_kinds' | 'preferred_kinds'>>(kind: string, modules: readonly M[]): M | undefined {
  const usable = modules.filter((m) => !m.interactive && (moduleKinds(m) ?? []).includes(kind))
  return usable.find((m) => m.preferred_kinds.includes(kind)) ?? usable[0]
}
