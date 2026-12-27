import { useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Download, FileText, NotebookPen, Pin, Plus, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateNotes, keys, useAutopilotSessions, useDownload, useFindings, useMeta, useNotes, usePatchRun } from '../api/hooks'
import type { Project, ProjectIn, ProjectRun, Run } from '../api/types'
import { AssessmentDialog } from '../components/assessment'
import { ReportApplications } from '../components/autopilot/Application'
import { ProjectFindings, reportedFindings } from '../components/findings'
import { Crumbs, Page } from '../components/Layout'
import { COMMON_METRICS, fmtMetric, TagEditor } from '../components/misc'
import { NoteDialog } from '../components/notes'
import { PendingSuggestions } from '../components/pendingSuggestions'
import { EditProjectDialog, projectPatch, refetchOnConflict } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { ConfidenceBadge, RunFailureBadge, RunStatusBadge } from '../components/status'
import { Button, buttonLinkClass, Card, Checkbox, EmptyState, Field, LoadError, Menu, MenuItem, MenuLabel, Select, Textarea, useFeedback } from '../components/ui'
import { notePath, projectPath, runPath } from '../lib/paths'
import { runResult } from '../lib/runResult'
import { useOnChange } from '../lib/useOnChange'
import { sortNotes } from '../lib/notes'
import { errorMessage, fmtDate, humanize, isolate } from '../lib/utils'

type ResultsMode = 'none' | 'sample' | 'all'

/** The project's report: which notes and runs are in it (runs in order), findings, export. */
export function ProjectReportPage() {
  const project = useCurrentProject()
  // Keyed by project, so options and dialogs never carry over to another project.
  return <Report key={project.id} project={project} />
}

function Report({ project }: { project: Project }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const download = useDownload()
  const [assessing, setAssessing] = useState(false)
  const [engaging, setEngaging] = useState(false)
  const [showExcluded, setShowExcluded] = useState(false)
  const [results, setResults] = useState<ResultsMode>('sample')
  // The findings are what a client reads; every run's own section can run to a hundred pages.
  const [scope, setScope] = useState<'findings' | 'full'>('findings')
  const reportUrl = (format: 'html' | 'md' | 'zip' | 'sarif', attached = false) => api.projects.reportUrl(project.id, format, results, attached, scope)
  const { data: findings = [] } = useFindings({ project_id: project.id })
  const { data: meta } = useMeta()
  const { data: notes = [] } = useNotes({ project_id: project.id })
  const notesInReport = notes.filter((n) => n.in_report).length
  const { data: sessions = [] } = useAutopilotSessions(project.id)
  const describesApplication = sessions.some((s) => s.app_model && s.app_in_report)
  // The report leaves out findings marked False Positive.
  const findingsInReport = reportedFindings(findings).length
  const members = project.runs ?? []
  const included = members.filter((m) => m.in_report)
  const excluded = members.filter((m) => !m.in_report)

  const update = (p: Project) => {
    qc.setQueryData(keys.project(p.id), p)
    qc.invalidateQueries({ queryKey: keys.projects })
  }
  const run = async (fn: () => Promise<Project>) => {
    try {
      update(await fn())
    } catch (e) {
      toast(`Could not update the report: ${errorMessage(e)}`, 'err')
      refetchOnConflict(qc, project.id, e)
    }
  }
  // A run's one note is its own Run Notes (also on its Details tab): the report prints it under the run.
  const patchRun = usePatchRun()
  // Reorder within the report; runs left out keep their place after it.
  const move = (i: number, d: -1 | 1) => {
    const ids = included.map((m) => m.run.id)
    ;[ids[i], ids[i + d]] = [ids[i + d], ids[i]]
    void run(() => api.projects.reorder(project.id, ids))
  }
  const empty = !included.length && !findingsInReport && !notesInReport && !describesApplication
  // A report exported now would show these runs half done or without results: say so before exporting.
  const unfinished = included.filter((m) => m.run.status === 'running' || m.run.status === 'queued').length
  const failed = included.filter((m) => m.run.status === 'failed').length
  // A finding without text reaches the reader as a bare title.
  const unwritten = reportedFindings(findings).filter((f) => !f.description.trim() || !f.recommendation.trim()).length

  return (
    <Page
      wide
      docTitle={`Report · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Report' }]} />}
      title="Report"
      subtitle={`${included.length} run${included.length === 1 ? '' : 's'} in the report · ${findingsInReport} finding${findingsInReport === 1 ? '' : 's'} · ${notesInReport} note${notesInReport === 1 ? '' : 's'}`}
      actions={
        <>
          <Menu
            trigger={
              <Button icon={<Download className="size-3.5" />} disabled={empty} title={empty ? 'Add a run or a finding first: the report is empty' : undefined}>
                Export
              </Button>
            }
          >
            <MenuLabel>Whole Report</MenuLabel>
            <MenuItem icon={<FileText />} onSelect={() => download(reportUrl('html', true), 'report.html')}>
              Report (HTML)
            </MenuItem>
            <MenuItem icon={<FileText />} onSelect={() => download(reportUrl('md'), 'report.md')}>
              Report (Markdown)
            </MenuItem>
            <MenuItem icon={<Download />} onSelect={() => download(reportUrl('zip'), 'report.zip')}>
              Report + All Data (ZIP)
            </MenuItem>
            <MenuItem icon={<Download />} onSelect={() => download(reportUrl('sarif'), 'findings.sarif')}>
              Findings (SARIF)
            </MenuItem>
          </Menu>
          <Button variant="primary" icon={<FileText className="size-3.5" />} disabled={empty} title={empty ? 'Add a run or a finding first: the report is empty' : undefined} onClick={() => window.open(reportUrl('html'), '_blank', 'noopener,noreferrer')}>
            Open Report
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex min-w-0 flex-col gap-3">
          {unwritten > 0 && (
            <p className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn" role="status">
              {unwritten === 1 ? '1 finding has' : `${unwritten} findings have`} no description or no recommendation: a reader of the report cannot act on {unwritten === 1 ? 'it' : 'them'}.{' '}
              <Link to={projectPath(project.id, 'findings')} className="font-medium underline">
                Edit Findings
              </Link>
            </p>
          )}
          {(unfinished > 0 || failed > 0) && (
            <p className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn" role="status">
              {unfinished > 0 && `${unfinished} run${unfinished === 1 ? ' in the report is' : 's in the report are'} still running or queued: an export now shows ${unfinished === 1 ? 'it' : 'them'} unfinished. `}
              {failed > 0 && `${failed} run${failed === 1 ? '' : 's'} in the report failed: the report shows the error. Untick In Report to leave ${failed === 1 ? 'it' : 'them'} out.`}
            </p>
          )}
          {included.length === 0 ? (
            <EmptyState
              title={members.length ? 'No Runs in the Report' : 'No Runs in This Project Yet'}
              action={
                <div className="flex gap-2">
                  <Link to={projectPath(project.id, 'new-run')} className={buttonLinkClass('primary')}>
                    <Plus className="size-3.5" /> New Run
                  </Link>
                  <Button icon={<ShieldCheck className="size-3.5" />} onClick={() => setAssessing(true)}>
                    Run Assessment
                  </Button>
                </div>
              }
            >
              {members.length ? 'Every run of the project is left out. Add runs back from the list below.' : 'New runs join the report automatically, in the order they start; chat sessions join when you add them. Reorder and annotate them here.'}
            </EmptyState>
          ) : (
            included.map((m, i) => (
              <MemberCard
                key={m.run.id}
                index={i}
                member={m}
                first={i === 0}
                last={i === included.length - 1}
                onMove={(d) => move(i, d)}
                onInReport={(v) => run(() => api.projects.setInReport(project.id, m.run.id, v))}
                onNote={(notes) => patchRun.mutate({ id: m.run.id, notes })}
              />
            ))
          )}
          {excluded.length > 0 && (
            <Card
              title={
                <button type="button" className="flex items-center gap-1 rounded focus-visible:outline-2 focus-visible:outline-accent" aria-expanded={showExcluded} onClick={() => setShowExcluded(!showExcluded)}>
                  {showExcluded ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                  Not in the Report ({excluded.length})
                </button>
              }
              subtitle="Chat sessions start here; runs you leave out stay in the project."
              bodyClassName={showExcluded ? 'flex flex-col divide-y divide-line p-0' : 'hidden'}
            >
              {excluded.map((m) => (
                <div key={m.run.id} className="flex items-center gap-3 px-4 py-2">
                  <div className="min-w-0 flex-1">
                    <Link to={runPath(m.run)} className="block truncate text-[13px] font-medium hover:text-accent">
                      {m.run.name}
                    </Link>
                    <div className="truncate text-xs text-muted">
                      {runDetailLine(m.run, m.run.module === 'chat' ? 'Chat Session' : (meta?.modules.find((x) => x.id === m.run.module)?.name ?? m.run.module), false)}
                    </div>
                  </div>
                  <RunStatusBadge status={m.run.status} error={m.run.error} />
                  <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => run(() => api.projects.setInReport(project.id, m.run.id, true))}>
                    Add to Report
                  </Button>
                </div>
              ))}
            </Card>
          )}
          <PendingSuggestions projectId={project.id} />
          <ProjectFindings projectId={project.id} />
        </div>
        <div className="flex flex-col gap-4">
          <Card title="Report Options" bodyClassName="flex flex-col gap-3">
            <Field
              label="Report Contents"
              help={
                scope === 'findings'
                  ? 'Summary, limits, findings with their evidence, coverage, and one line per run.'
                  : "Also every run's parameters, metrics and tables, the planted canaries and the usage."
              }
            >
              <Select value={scope} onChange={(e) => setScope(e.target.value as 'findings' | 'full')}>
                <option value="findings">Findings Only</option>
                <option value="full">Full</option>
              </Select>
            </Field>
            <Field
              label="Individual Results in the Report"
              help={scope === 'findings' ? 'Full reports only. The ZIP export always contains every result.' : 'Summaries and tables are always included. The ZIP export always contains every result of the runs in the report.'}
            >
              <Select value={results} disabled={scope === 'findings'} onChange={(e) => setResults(e.target.value as ResultsMode)}>
                <option value="none">None</option>
                <option value="sample">First 10 per Run</option>
                <option value="all">All</option>
              </Select>
            </Field>
          </Card>
          <Card title="About" bodyClassName="flex flex-col gap-3">
            <DescriptionFields project={project} onSave={(p) => run(() => api.projects.patch(project.id, projectPatch(project, p)))} />
            <Button size="sm" title="Client, assessor, period, scope, rules and classification, printed under the report title" onClick={() => setEngaging(true)}>
              Engagement Details…
            </Button>
          </Card>
          <ReportApplications projectId={project.id} />
          <ReportNotes projectId={project.id} />
        </div>
      </div>
      <AssessmentDialog project={project} open={assessing} onOpenChange={setAssessing} onLaunched={update} />
      <EditProjectDialog project={project} open={engaging} onOpenChange={setEngaging} showEngagement />
    </Page>
  )
}

/**
 * The line under a run's name: module, target, prompt set and date, leaving out what the name already
 * says (a default name is "Module · Target", with the prompt set for some modules).
 */
function runDetailLine(run: Pick<Run, 'name' | 'target_name' | 'prompt_set_name' | 'created_at'>, moduleName: string, withSet: boolean): string {
  const parts = [moduleName, run.target_name ?? '—', withSet ? run.prompt_set_name : null].filter((p): p is string => !!p && !run.name.includes(p))
  return [...parts, fmtDate(run.created_at)].join(' · ')
}

/** The project's notes with their In Report switch (printed after the description, pinned first). */
function ReportNotes({ projectId }: { projectId: string }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: notes = [], error: notesError } = useNotes({ project_id: projectId })
  const [creating, setCreating] = useState(false)
  // The report's own order: pinned first, then oldest first.
  const ordered = sortNotes(notes, 'oldest')
  const inReport = notes.filter((n) => n.in_report).length
  const toggle = async (id: string, v: boolean) => {
    try {
      await api.notes.patch(id, { in_report: v })
      invalidateNotes(qc)
    } catch (e) {
      toast(`Could not update the note: ${errorMessage(e)}`, 'err')
    }
  }
  return (
    <Card
      title={`Notes (${inReport} of ${notes.length} in the Report)`}
      subtitle="Printed before the findings, pinned first."
      actions={
        <Button size="sm" variant="ghost" icon={<NotebookPen className="size-3.5" />} onClick={() => setCreating(true)} title="Write a note for the report">
          New Note
        </Button>
      }
      bodyClassName="flex flex-col gap-1.5"
    >
      <LoadError what="notes" error={notesError} />
      {notes.length === 0 && !notesError && <p className="text-[13px] text-muted">No notes yet. Write a summary, the scope or open questions, and tick In Report.</p>}
      {ordered.map((n) => (
        <div key={n.id} className="flex items-center gap-2">
          <Checkbox checked={n.in_report} onChange={(v) => toggle(n.id, v)} ariaLabel={`Print “${n.title}” in the report`} />
          {n.pinned && <Pin className="size-3 shrink-0 text-accent" aria-label="Pinned" />}
          <Link to={notePath(n)} className="min-w-0 flex-1 truncate text-[13px] hover:text-accent" title="Open in Notes">
            {n.title}
          </Link>
        </div>
      ))}
      {notes.length > 0 && (
        <Link to={projectPath(projectId, 'notes')} className="mt-1 text-xs text-muted hover:text-accent">
          Open Notes
        </Link>
      )}
      <NoteDialog open={creating} onOpenChange={setCreating} projectId={projectId} defaults={{ in_report: true }} />
    </Card>
  )
}

function DescriptionFields({ project, onSave }: { project: Project; onSave: (p: Partial<ProjectIn>) => void }) {
  const [description, setDescription] = useState(project.description)
  useOnChange(project.description, setDescription)
  return (
    <>
      <Field label="Description" help="Shown under the report title.">
        <Textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} onBlur={() => description !== project.description && onSave({ description })} />
      </Field>
      <Field label="Tags">
        <TagEditor tags={project.tags} onChange={(tags) => onSave({ tags })} />
      </Field>
    </>
  )
}

// A metric the run has no value for ("—") says nothing on a card.
const hasValue = (key: string, v: unknown) => fmtMetric(key, v) !== '—'

function MemberCard({ index, member, first, last, onMove, onInReport, onNote }: { index: number; member: ProjectRun; first: boolean; last: boolean; onMove: (d: -1 | 1) => void; onInReport: (v: boolean) => void; onNote: (note: string) => void }) {
  const { run } = member
  const { data: meta } = useMeta()
  const [note, setNote] = useState(run.notes)
  useOnChange(run.notes, setNote)
  const metrics = run.summary?.metrics ?? {}
  const moduleName = meta?.modules.find((m) => m.id === run.module)?.name ?? run.module
  const result = runResult(run)
  // The key result is shown first; don't repeat it among the highlights, under its name or another.
  const highlights = Object.entries(metrics)
    .filter(([k, v]) => hasValue(k, v))
    .filter(([k, v]) => !COMMON_METRICS.has(k) && humanize(k).toLowerCase() !== result?.title.toLowerCase() && !(result?.value != null && v === result.value))
    .slice(0, 3)
  // The failure and block badges say what went wrong; a bare error rate would count blocks (a defence) too.
  const common: [string, unknown][] = run.summary?.outcome_totals ? [['requests', metrics.requests]] : [['requests', metrics.requests], ['error_rate', metrics.error_rate]]
  return (
    <Card bodyClassName="flex flex-col gap-2.5 p-3.5">
      {/* On a narrow screen the controls go below: beside the name they cut it to a few letters. */}
      <div className="flex flex-wrap items-start gap-3">
        <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-surface-2 text-xs font-medium tabular">{index + 1}</span>
        <div className="min-w-0 flex-1 basis-48">
          <div className="flex flex-wrap items-center gap-2">
            <Link to={runPath(run)} className="truncate font-medium hover:text-accent">
              {run.name}
            </Link>
            <RunStatusBadge status={run.status} error={run.error} />
            <RunFailureBadge run={run} />
          </div>
          <div className="text-xs text-muted">{runDetailLine(run, moduleName, true)}</div>
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-1">
          <Checkbox checked={member.in_report} onChange={onInReport} label={<span className="text-xs">In Report</span>} />
          <Button variant="ghost" size="sm" icon={<ArrowUp className="size-3.5" />} disabled={first} onClick={() => onMove(-1)} aria-label={`Move ${isolate(run.name)} up`} title="Move up" />
          <Button variant="ghost" size="sm" icon={<ArrowDown className="size-3.5" />} disabled={last} onClick={() => onMove(1)} aria-label={`Move ${isolate(run.name)} down`} title="Move down" />
        </div>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-1 pl-9 text-xs">
        {result && (
          <span>
            <span className="text-muted">{result.title}: </span>
            <span className="font-semibold tabular">{result.text}</span>
            <ConfidenceBadge confidence={result.confidence} className="ml-1.5 align-middle" />
          </span>
        )}
        {[...common, ...highlights].filter(([k, v]) => hasValue(k, v)).map(([k, v]) => (
          <span key={k}>
            <span className="text-muted">{humanize(k)}: </span>
            <span className="font-medium tabular">{fmtMetric(k, v)}</span>
          </span>
        ))}
      </div>
      <div className="flex flex-col gap-1.5 pl-9">
        {/* The run's own Run Notes (the same text as on its Details tab), printed under it in the report. */}
        <Textarea
          rows={note ? 2 : 1}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          onBlur={() => note !== run.notes && onNote(note)}
          placeholder="Run notes: printed under this run in the report (optional)…"
          aria-label={`Run notes for ${isolate(run.name)}`}
          className={note ? 'min-h-14 text-[13px]' : 'min-h-0 text-[13px]'}
        />
      </div>
    </Card>
  )
}
