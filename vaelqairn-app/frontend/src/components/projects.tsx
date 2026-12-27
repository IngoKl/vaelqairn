import { useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { FolderInput, FolderPlus, Stethoscope, Trash } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { api, ApiError } from '../api/client'
import { keys, useMeta, useModule, useProjects, useHelperModels, useTargets } from '../api/hooks'
import type { ModuleInfo, Project, ProjectIn, Run, RunCreate, Target } from '../api/types'
import { forgetProject, rememberProject } from '../lib/lastProject'
import { projectPath } from '../lib/paths'
import { NO_ROWS, NO_SCOPE, rowsOf, rowsProblem, scopeOf } from '../lib/scope'
import { moduleKinds, targetFits, unfitReason } from '../lib/surfaces'
import { useOnChange, useResetOnOpen } from '../lib/useOnChange'
import { errorMessage, fmtInt, fmtRelative, plural } from '../lib/utils'
import { defaultsFor } from '../lib/schemaForm'
import { EngagementFields, NO_ENGAGEMENT } from './engagement'
import { pendingTargetId } from './projectScope'
import { ScopeSection } from './scope'
import { Button, Checkbox, Dialog, ErrorBox, Field, Input, LoadError, Select, Textarea, useFeedback, useGuardedClose } from './ui'

/* ------------------------------------------------------------------ baseline */
/** The Target Baseline module, if this installation has it. */
export function useBaselineModule(): ModuleInfo | undefined {
  return useModule('baseline')
}

export const BASELINE_HINT = 'Runs a quick, paced first look at each target: a short series of requests.'

/** Whether Target Baseline can run against a target (it needs a chat or model API surface; an MCP server has none). */
export function useBaselineFits(): (t: Pick<Target, 'connector_type'>) => boolean {
  const baseline = useBaselineModule()
  const { data: meta } = useMeta()
  return (t) => !!baseline && targetFits(t, meta?.connectors ?? [], moduleKinds(baseline))
}

/** A Target Baseline run (default settings) of one target, as New Project and the overview start it. */
function baselineRun(targetId: string, mod: ModuleInfo, projectId: string | null = null): RunCreate {
  return { module: mod.id, target_id: targetId, project_id: projectId, prompt_set_id: null, variables: {}, params: defaultsFor(mod.params_schema), options: {}, name: '', tags: [], notes: '' }
}

/** Launch a Target Baseline run (default settings) for one target in a project. */
export function launchBaseline(projectId: string, targetId: string, mod: ModuleInfo): Promise<Run> {
  return api.runs.create(baselineRun(targetId, mod, projectId))
}

/** How many requests the baselines of these targets send in all, from the server's estimate (``null`` until known). */
function useBaselineRequests(targetIds: string[], mod: ModuleInfo | undefined, enabled: boolean): number | null {
  const { data } = useQuery({
    queryKey: keys.baselineEstimate(targetIds),
    enabled: enabled && !!mod && targetIds.length > 0,
    queryFn: async () => {
      if (!mod) return 0
      const all = await Promise.all(targetIds.map((id) => api.runs.estimate(baselineRun(id, mod))))
      return all.reduce((n, e) => n + e.requests, 0)
    },
  })
  return data ?? null
}

/** Refresh what shows a project's runs after launching or moving some. */
export function invalidateProjectData(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: keys.anyRuns })
  qc.invalidateQueries({ queryKey: keys.anyRun })
  qc.invalidateQueries({ queryKey: keys.projects })
  qc.invalidateQueries({ queryKey: keys.findings })
  qc.invalidateQueries({ queryKey: keys.chats })
  qc.invalidateQueries({ queryKey: keys.tags }) // new runs may bring new tags (an assessment's "assessment")
  qc.invalidateQueries({ queryKey: keys.notes }) // notes about a moved run move with it
  qc.invalidateQueries({ queryKey: keys.search })
  // Per-project views that depend on which runs a project holds.
  qc.invalidateQueries({ queryKey: keys.anyCanaries })
  qc.invalidateQueries({ queryKey: keys.anyUsage })
}

/* ------------------------------------------------------------------ targets */
function connectorName(meta: ReturnType<typeof useMeta>['data'], t: Target) {
  return meta?.connectors.find((c) => c.type_id === t.connector_type)?.display_name ?? t.connector_type
}

/** Pick library targets for a project (checkboxes, in library order). */
function TargetChecklist({ value, onChange, onLeave, onCreate }: { value: string[]; onChange: (ids: string[]) => void; onLeave?: () => void; onCreate?: { label: string; run: () => void } }) {
  const { data: targets = [], isLoading, error } = useTargets()
  const { data: meta } = useMeta()
  const picked = new Set(value)
  const toggle = (id: string, on: boolean) => onChange(on ? [...value, id] : value.filter((x) => x !== id))
  return (
    <div className="flex flex-col gap-1.5">
      {targets.length > 0 ? (
        <div className="flex max-h-52 flex-col overflow-y-auto rounded-md border border-line">
          {targets.map((t) => (
            <div key={t.id} className="flex items-center gap-2 border-b border-line px-3 py-1.5 last:border-0 hover:bg-surface-2">
              <Checkbox
                checked={picked.has(t.id)}
                onChange={(v) => toggle(t.id, v)}
                label={
                  <span className="flex min-w-0 items-baseline gap-2 text-[13px]">
                    <span className="truncate font-medium">{t.name}</span>
                    <span className="truncate text-xs text-muted">{connectorName(meta, t)}</span>
                  </span>
                }
              />
            </div>
          ))}
        </div>
      ) : error ? (
        <LoadError what="targets" error={error} />
      ) : (
        !isLoading && <p className="rounded-md border border-dashed border-line px-3 py-2.5 text-[13px] text-muted">The target library is empty. Create a target first, then add it here (or later, from the project).</p>
      )}
      {onCreate && !targets.length && !isLoading && !error ? (
        // Leaving for the library would lose what was typed: save first, then go there.
        <Button size="sm" variant="primary" className="self-start" onClick={onCreate.run}>
          {onCreate.label}
        </Button>
      ) : (
        <Link to="/targets" onClick={onLeave} className="self-start text-xs text-accent hover:underline">
          {targets.length ? 'New target? Create it in the Targets library' : 'Create a Target'}
        </Link>
      )}
    </div>
  )
}

const GUARDED_FIELDS = ['name', 'description', 'tags', 'target_ids', 'engagement', 'scope'] as const

/**
 * The fields of ``next`` that differ from ``project``, each with the value seen (``expected``): the server
 * refuses (409) a field changed elsewhere since, instead of overwriting it. Unchanged fields are not sent.
 */
export function projectPatch(project: Pick<Project, (typeof GUARDED_FIELDS)[number]>, next: Partial<ProjectIn>): Partial<ProjectIn> & { expected: Partial<ProjectIn> } {
  const changes: Record<string, unknown> = {}
  const expected: Record<string, unknown> = {}
  for (const k of GUARDED_FIELDS) {
    if (!(k in next) || JSON.stringify(next[k]) === JSON.stringify(project[k])) continue
    changes[k] = next[k]
    expected[k] = project[k]
  }
  return { ...(changes as Partial<ProjectIn>), expected }
}

/** After a save refused because the project changed elsewhere (409): load it again, so the page shows the stored version. */
export function refetchOnConflict(qc: QueryClient, projectId: string, e: unknown) {
  if (!(e instanceof ApiError && e.status === 409)) return
  void qc.invalidateQueries({ queryKey: keys.project(projectId) })
  void qc.invalidateQueries({ queryKey: keys.projects })
}

/** Add a library target to a project (e.g. picked in New Run), with a toast. */
function useAddProjectTarget() {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: targets = [] } = useTargets()
  return async (project: Project, targetId: string): Promise<Project | null> => {
    if (!targetId || project.target_ids.includes(targetId)) return null
    try {
      const updated = await api.projects.patch(project.id, projectPatch(project, { target_ids: [...project.target_ids, targetId] }))
      qc.setQueryData(keys.project(updated.id), (old: Project | undefined) => ({ ...updated, runs: old?.runs ?? updated.runs }))
      qc.invalidateQueries({ queryKey: keys.projects })
      toast(`Added “${targets.find((t) => t.id === targetId)?.name ?? 'the target'}” to this project`, 'ok')
      return updated
    } catch (e) {
      toast(`Could not add the target to the project: ${errorMessage(e)}`, 'err')
      refetchOnConflict(qc, project.id, e)
      return null
    }
  }
}

/**
 * Target picker inside a project: the project's targets first ("In This Project"), then the rest of
 * the library. Picking a library target adds it to the project. With `kinds` (the surface kinds a
 * module can run against), other targets are shown disabled, with the reason.
 */
export function ProjectTargetSelect({ project, value, onChange, ariaLabel, className, label, kinds, helpers = false }: { /** Offer the helper models instead, which belong to no project. */ helpers?: boolean; project: Project; value: string; onChange: (id: string) => void; ariaLabel?: string; className?: string; label?: (t: Target) => ReactNode; kinds?: readonly string[] }) {
  const { data: systems = [], error } = useTargets()
  const { data: models = [] } = useHelperModels()
  const targets = helpers ? models : systems
  const { data: meta } = useMeta()
  const addTarget = useAddProjectTarget()
  const inProject = project.target_ids.map((id) => targets.find((t) => t.id === id)).filter((t): t is Target => !!t)
  const library = targets.filter((t) => !project.target_ids.includes(t.id))
  const named = label ?? ((t: Target) => t.name)
  const connectors = meta?.connectors ?? []
  const show = (t: Target) => {
    const why = unfitReason(t, connectors, kinds)
    return why ? `${t.name} (${why})` : named(t)
  }
  const disabled = (t: Target) => !targetFits(t, connectors, kinds)
  return (
    <Select
      className={className}
      aria-label={ariaLabel}
      value={value}
      onChange={(e) => {
        const id = e.target.value
        onChange(id)
        if (id && !helpers && !project.target_ids.includes(id)) void addTarget(project, id)
      }}
    >
      {targets.length === 0 && <option value="">{error ? 'Targets Not Loaded' : 'No Targets Yet'}</option>}
      {!value && targets.length > 0 && <option value="">— Choose a Target —</option>}
      {inProject.length > 0 && (
        <optgroup label="In This Project">
          {inProject.map((t) => (
            <option key={t.id} value={t.id} disabled={disabled(t)}>
              {show(t)}
            </option>
          ))}
        </optgroup>
      )}
      {library.length > 0 && (
        <optgroup label={helpers ? 'Helper Models' : 'Library'}>
          {library.map((t) => (
            <option key={t.id} value={t.id} disabled={disabled(t)}>
              {show(t)}
            </option>
          ))}
        </optgroup>
      )}
    </Select>
  )
}

/**
 * The default target of a project page: the one asked for, else the project's first, else the
 * library's first; with `fits`, only targets it accepts (e.g. chat targets for a chat module).
 */
export function defaultTargetId(project: Project, targets: Target[], wanted?: string | null, fits?: (t: Target) => boolean): string {
  const ok = targets.filter((t) => !fits || fits(t))
  if (wanted && ok.some((t) => t.id === wanted)) return wanted
  return project.target_ids.find((id) => ok.some((t) => t.id === id)) ?? ok[0]?.id ?? ''
}

/* ------------------------------------------------------------------ project dialogs */
/** New project: name, description, targets, scope and (when available) a baseline of each target. */
export function NewProjectDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [targetIds, setTargetIds] = useState<string[]>([])
  const [scope, setScope] = useState(NO_ROWS)
  const [baselineChoice, setBaselineChoice] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const baseline = useBaselineModule()
  const baselineFits = useBaselineFits()
  const { data: targets = [] } = useTargets()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useFeedback()
  // Start with the target the user asked to run, or the library's only target: once the dialog opens
  // and again when the library arrives later, until the user picks targets themselves.
  const [picked, setPicked] = useState(false)
  const suggested = (): string[] => {
    const wanted = pendingTargetId()
    return wanted && targets.some((t) => t.id === wanted) ? [wanted] : targets.length === 1 ? [targets[0].id] : []
  }
  useResetOnOpen(open, () => {
    setName('')
    setDescription('')
    setTargetIds(suggested())
    setPicked(false)
    setScope(NO_ROWS)
    setBaselineChoice(null)
    setError(null)
  })
  useOnChange(targets.length, () => {
    if (open && !picked) setTargetIds(suggested())
  })
  const pickTargets = (ids: string[]) => {
    setPicked(true)
    setTargetIds(ids)
  }
  const guardedClose = useGuardedClose(onOpenChange, !!(name.trim() || description.trim()))
  // Only targets Target Baseline can talk to (a chat or model API surface) get a baseline.
  const baselineIds = targetIds.filter((id) => {
    const t = targets.find((x) => x.id === id)
    return !!t && baselineFits(t)
  })
  const skipped = targetIds.length - baselineIds.length
  // On by default as soon as a target is picked; the user's choice sticks.
  const doBaseline = !!baseline && baselineIds.length > 0 && (baselineChoice ?? true)
  const baselineRequests = useBaselineRequests(baselineIds, baseline, open)

  const problem = rowsProblem(scope)
  const create = async (thenAddTarget = false) => {
    if (busy || !name.trim() || problem) return
    setBusy(true)
    setError(null)
    try {
      const p = await api.projects.create({ name: name.trim(), description, target_ids: targetIds, scope: scopeOf(scope) })
      if (thenAddTarget) {
        invalidateProjectData(qc)
        onOpenChange(false)
        rememberProject(p.id)
        toast(`Created “${p.name}”. Create its first target here; it joins the project.`, 'ok')
        navigate(`/targets?join=${encodeURIComponent(p.id)}`)
        return
      }
      if (doBaseline && baseline) {
        const results = await Promise.allSettled(baselineIds.map((t) => launchBaseline(p.id, t, baseline)))
        const failed = results.flatMap((r, i) => (r.status === 'rejected' ? [`${targets.find((t) => t.id === baselineIds[i])?.name ?? baselineIds[i]}: ${(r.reason as Error).message}`] : []))
        if (failed.length) toast(`Baseline could not start for ${failed.join('; ')}`, 'err')
        else toast(`Baseline started for ${baselineIds.length} target${baselineIds.length === 1 ? '' : 's'}`, 'ok')
      }
      invalidateProjectData(qc)
      onOpenChange(false)
      navigate(projectPath(p.id))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={!!(name.trim() || description.trim())}
      title="New Project"
      description="Everything you do happens in a project: its runs, chats, findings and report."
      footer={
        <>
          <Button onClick={() => void guardedClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={!name.trim() || !!problem} title={problem || undefined} loading={busy} onClick={() => void create()}>
            {doBaseline ? 'Create and Start Baseline' : 'Create Project'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3.5">
        <Field label="Name" required>
          <Input autoFocus value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void create()} placeholder="e.g. Support bot evaluation, November" />
        </Field>
        <Field label="Description" help="Shown at the top of the report.">
          <Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Field label="Targets" help="The systems this project looks at. Targets live in the shared library; add more later.">
          <TargetChecklist
            value={targetIds}
            onChange={pickTargets}
            onLeave={() => onOpenChange(false)}
            onCreate={{
              label: name.trim() ? 'Create the Project, Then a Target' : 'Name the Project, Then Create a Target',
              run: () => (name.trim() ? void create(true) : setError('Name the project first: it is saved before you go to the Targets library.')),
            }}
          />
        </Field>
        <ScopeSection value={scope} onChange={setScope} />
        {problem && <p className="text-xs text-warn">{problem}</p>}
        {baseline && (
          <div className="rounded-md border border-line px-3 py-2.5">
            <Checkbox
              checked={doBaseline}
              disabled={!baselineIds.length}
              onChange={setBaselineChoice}
              label={
                <span className="flex items-center gap-1.5 text-[13px] font-medium">
                  <Stethoscope className="size-3.5 text-muted" /> Establish a Baseline
                </span>
              }
            />
            <p className="mt-1 pl-6 text-xs text-muted">
              {baselineIds.length ? BASELINE_HINT : targetIds.length ? 'A baseline needs a chat target.' : 'Pick a target to establish its baseline.'}
              {baselineIds.length > 0 && baselineRequests != null && ` About ${fmtInt(baselineRequests)} requests in all.`}
              {skipped > 0 && ` ${skipped === 1 ? 'One picked target has' : `${skipped} picked targets have`} no chat or model API surface: no baseline for ${skipped === 1 ? 'it' : 'them'} (open the project to run a module made for ${skipped === 1 ? 'it' : 'them'}).`}
            </p>
          </div>
        )}
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}

/** Edit a project's name, description, targets, scope and engagement details. */
export function EditProjectDialog({ project, open, onOpenChange, showEngagement, showScope }: { project: Project; open: boolean; onOpenChange: (v: boolean) => void; showEngagement?: boolean; showScope?: boolean }) {
  const [name, setName] = useState(project.name)
  const [description, setDescription] = useState(project.description)
  const [targetIds, setTargetIds] = useState<string[]>(project.target_ids)
  const [engagement, setEngagement] = useState(project.engagement ?? NO_ENGAGEMENT)
  const [scope, setScope] = useState(() => rowsOf(project.scope))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const qc = useQueryClient()
  useResetOnOpen(open, () => {
    setName(project.name)
    setDescription(project.description)
    setTargetIds(project.target_ids)
    setEngagement(project.engagement ?? NO_ENGAGEMENT)
    setScope(rowsOf(project.scope))
    setError(null)
  })
  const dirty = open && (name !== project.name || description !== project.description || targetIds.join() !== project.target_ids.join() || JSON.stringify(engagement) !== JSON.stringify(project.engagement ?? NO_ENGAGEMENT) || JSON.stringify(scopeOf(scope)) !== JSON.stringify(project.scope ?? NO_SCOPE))
  const problem = rowsProblem(scope)
  const guardedClose = useGuardedClose(onOpenChange, dirty)
  const save = async () => {
    if (busy || !name.trim() || problem) return
    setBusy(true)
    setError(null)
    try {
      const p = await api.projects.patch(project.id, projectPatch(project, { name: name.trim(), description, target_ids: targetIds, engagement, scope: scopeOf(scope) }))
      qc.setQueryData(keys.project(p.id), p)
      qc.invalidateQueries({ queryKey: keys.projects })
      onOpenChange(false)
    } catch (e) {
      setError(e)
      refetchOnConflict(qc, project.id, e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      title="Edit Project"
      footer={
        <>
          <Button onClick={() => void guardedClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={!name.trim() || !!problem} title={problem || undefined} loading={busy} onClick={save}>
            Save
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3.5">
        <Field label="Name" required>
          <Input autoFocus value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && save()} />
        </Field>
        <Field label="Description" help="Shown at the top of the report.">
          <Textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Field label="Targets" help="Removing a target keeps its runs in the project.">
          <TargetChecklist value={targetIds} onChange={setTargetIds} onLeave={() => onOpenChange(false)} />
        </Field>
        <ScopeSection value={scope} onChange={setScope} open={showScope} />
        <EngagementFields value={engagement} onChange={setEngagement} open={showEngagement} />
        {problem && <p className="text-xs text-warn">{problem}</p>}
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}

/** Delete a project and everything in it, after typing its name. */
export function DeleteProjectDialog({ project, open, onOpenChange }: { project: Project; open: boolean; onOpenChange: (v: boolean) => void }) {
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useFeedback()
  useResetOnOpen(open, () => {
    setTyped('')
    setError(null)
  })
  const matches = typed.trim() === project.name.trim()
  const running = project.running_count > 0
  const remove = async () => {
    if (!matches || busy || running) return
    setBusy(true)
    setError(null)
    try {
      const out = await api.projects.remove(project.id)
      forgetProject(project.id)
      onOpenChange(false)
      navigate('/')
      qc.removeQueries({ queryKey: keys.project(project.id) })
      invalidateProjectData(qc)
      const d = out.deleted
      toast(`Deleted “${project.name}” with ${plural(d.runs, 'run')}, ${plural(d.chats, 'chat session')}, ${plural(d.findings, 'finding')} and ${plural(d.notes ?? 0, 'note')}`, 'ok')
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Delete This Project?"
      description="The project and everything in it are deleted permanently. Targets and prompt sets stay in the library."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)} autoFocus>
            Cancel
          </Button>
          <Button variant="danger" icon={<Trash className="size-3.5" />} disabled={!matches || running} loading={busy} onClick={remove}>
            Delete Project
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-[13px]">
        <ul className="list-disc pl-5 text-muted">
          <li>{plural(project.run_count, 'run')}, with results and annotations</li>
          <li>{plural(project.chat_count, 'chat session')}</li>
          <li>{plural(project.finding_count, 'finding')} with their evidence</li>
          <li>{plural(project.note_count ?? 0, 'note')}</li>
          <li>the report order</li>
        </ul>
        {(project.created_account_count ?? 0) > 0 && (
          <p className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-warn">
            {plural(project.created_account_count ?? 0, 'account')} that Autopilot created in tested applications {project.created_account_count === 1 ? 'is' : 'are'} still there. Their passwords are deleted with the project: use Clean Up on the session’s Accounts tab first.
          </p>
        )}
        {running && <p className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-warn">{plural(project.running_count, 'run is', 'runs are')} still running. Stop them first.</p>}
        <Field label="Type the Project Name to Confirm" help={<>Type “{project.name}” exactly.</>}>
          <Input value={typed} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && remove()} placeholder={project.name} autoComplete="off" />
        </Field>
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}

/** Move runs (with their findings) to another project, or to a new one. */
export function MoveToProjectDialog({ runIds, fromProjectId, open, onOpenChange, onMoved }: { runIds: string[]; fromProjectId?: string | null; open: boolean; onOpenChange: (v: boolean) => void; onMoved?: (p: Project) => void }) {
  const { data: projects = [] } = useProjects()
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const others = projects.filter((p) => p.id !== fromProjectId)
  useResetOnOpen(open, () => setName(''))

  const move = async (projectId: string | null) => {
    setBusy(true)
    try {
      const id = projectId ?? (await api.projects.create({ name: name.trim() })).id
      const p = await api.projects.moveRuns(id, runIds)
      invalidateProjectData(qc)
      toast(
        <span>
          Moved {runIds.length === 1 ? 'the run' : `${runIds.length} runs`} to{' '}
          <Link to={projectPath(p.id)} className="font-medium underline">
            {p.name}
          </Link>
        </span>,
        'ok',
      )
      onOpenChange(false)
      onMoved?.(p)
    } catch (e) {
      toast(`Could not move the runs: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={runIds.length === 1 ? 'Move Run to Project' : `Move ${runIds.length} Runs to Project`}
      description="A run belongs to one project. Its findings move with it; it goes to the end of the new project's report."
    >
      <div className="flex flex-col gap-3">
        {others.length > 0 ? (
          <div className="flex max-h-72 flex-col overflow-y-auto rounded-md border border-line">
            {others.map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={busy}
                onClick={() => move(p.id)}
                className="flex items-center justify-between gap-3 border-b border-line px-3 py-2 text-left last:border-0 hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent disabled:opacity-60"
              >
                <span className="min-w-0">
                  <span className="block truncate text-[13px] font-medium">{p.name}</span>
                  <span className="text-xs text-muted">
                    {plural(p.run_count, 'run')} · active {fmtRelative(p.last_activity_at ?? p.updated_at)}
                  </span>
                </span>
                <FolderInput className="size-4 shrink-0 text-muted" />
              </button>
            ))}
          </div>
        ) : (
          <p className="text-[13px] text-muted">There is no other project yet. Create one below.</p>
        )}
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            if (name.trim()) void move(null)
          }}
        >
          <Input className="flex-1" placeholder="New project name" aria-label="New project name" value={name} onChange={(e) => setName(e.target.value)} />
          <Button type="submit" variant="primary" icon={<FolderPlus className="size-3.5" />} disabled={busy || !name.trim()}>
            Create and Move
          </Button>
        </form>
      </div>
    </Dialog>
  )
}
