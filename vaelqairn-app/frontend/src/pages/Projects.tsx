import { ArrowRight, Circle, CircleCheck, FolderKanban, ListChecks, MessageSquare, Plus, Search, ShieldAlert, Target } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useMeta, useProjects, usePromptSets, useTargets } from '../api/hooks'
import type { Project, Severity, Target as TargetT } from '../api/types'
import { SEVERITIES, SEVERITY_TONE, severityLabel } from '../components/findings'
import { Page } from '../components/Layout'
import { PracticeTargets } from '../components/target/PracticeTargets'
import { NewProjectDialog } from '../components/projects'
import { Badge, Button, buttonLinkClass, Card, EmptyState, ErrorBox, focusRing, Input, Loading } from '../components/ui'
import { useLastProject } from '../lib/lastProject'
import { projectPath } from '../lib/paths'
import { cn, fmtRelative, plural, truncate } from '../lib/utils'

export function ProjectsHomePage() {
  const { data: projects, isLoading, error } = useProjects()
  const { data: targets = [], isSuccess: targetsLoaded } = useTargets()
  const { data: meta } = useMeta()
  const last = useLastProject()
  const [creating, setCreating] = useState(false)
  const [q, setQ] = useState('')
  const lastProject = projects?.find((p) => p.id === last)
  const brokenPlugins = meta?.plugins.filter((p) => !p.ok) ?? []
  const sorted = useMemo(() => {
    const text = q.trim().toLowerCase()
    return [...(projects ?? [])]
      .filter((p) => !text || `${p.name} ${p.description}`.toLowerCase().includes(text))
      .sort((a, b) => (b.last_activity_at ?? b.updated_at).localeCompare(a.last_activity_at ?? a.updated_at))
  }, [projects, q])
  const empty = projects?.length === 0

  return (
    <Page
      title="Projects"
      subtitle="Each project holds the runs, chats, findings and report for one piece of work. Targets and prompt sets are a shared library."
      actions={
        <>
          {lastProject && (
            <Link to={projectPath(lastProject.id)} className={buttonLinkClass('secondary', 'md', 'max-w-72')}>
              <span className="truncate">Continue in {lastProject.name}</span>
              <ArrowRight className="size-3.5 shrink-0" />
            </Link>
          )}
          <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
            New Project
          </Button>
        </>
      }
    >
      {brokenPlugins.length > 0 && (
        <Card title="Plugins That Failed to Load" className="mb-5 border-warn/40">
          {brokenPlugins.map((p) => (
            <details key={p.path} className="mb-2">
              <summary className="cursor-pointer font-mono text-xs">{p.path}</summary>
              <pre className="mt-2 overflow-x-auto rounded bg-surface-2 p-2 text-[11px] text-err">{p.error}</pre>
            </details>
          ))}
        </Card>
      )}
      {isLoading && <Loading />}
      <ErrorBox error={error} />

      {empty && (
        <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
          <EmptyState
            icon={<FolderKanban className="size-9" />}
            title="Start with a Project"
            action={
              <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
                Create Your First Project
              </Button>
            }
          >
            <p>
              A project is one piece of work, such as evaluating a support bot or a red-team engagement. Pick the targets it covers; every run, chat session and finding you make in it stays together and ends up in one report.
            </p>
          </EmptyState>
          <GettingStarted targets={targets} hasProjects={false} onCreate={() => setCreating(true)} />
        </div>
      )}

      {projects && projects.length > 0 && (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative w-72 max-w-full">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
              <Input className="pl-8" placeholder="Search projects…" aria-label="Search projects" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            <span className="ml-auto text-xs text-muted tabular">
              {sorted.length === projects.length ? `${projects.length} project${projects.length === 1 ? '' : 's'}` : `${sorted.length} of ${projects.length}`}
            </span>
          </div>
          {sorted.length === 0 ? (
            <p className="rounded-lg border border-dashed border-line px-4 py-6 text-center text-[13px] text-muted">No project matches “{q}”.</p>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {sorted.map((p) => (
                <ProjectCard key={p.id} project={p} targets={targets} targetsLoaded={targetsLoaded} />
              ))}
            </div>
          )}
          {targetsLoaded && targets.length === 0 && (
            <div className="mt-5 max-w-xl">
              <GettingStarted targets={targets} hasProjects onCreate={() => setCreating(true)} />
            </div>
          )}
        </>
      )}

      {/* Waits for the list, so arriving projects never push it down the page. */}
      {meta && !isLoading && (
        <p className="mt-6 text-xs text-faint">
          Data: <code className="font-mono break-all">{meta.data_dir}</code> · Plugins: <code className="font-mono break-all">{meta.plugins_dir}</code> · {meta.connectors.length} connectors, {meta.modules.filter((m) => !m.interactive).length} modules
        </p>
      )}
      <NewProjectDialog open={creating} onOpenChange={setCreating} />
    </Page>
  )
}

function ProjectCard({ project: p, targets, targetsLoaded }: { project: Project; targets: TargetT[]; targetsLoaded: boolean }) {
  const names = p.target_ids.map((id) => targets.find((t) => t.id === id)?.name).filter((n): n is string => !!n)
  const severities = SEVERITIES.filter((s) => (p.findings_by_severity[s] ?? 0) > 0)
  return (
    <Link
      to={projectPath(p.id)}
      className="group flex min-w-0 flex-col gap-2.5 rounded-lg border border-line bg-surface p-4 shadow-xs transition-colors hover:border-line-strong hover:bg-surface-2/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
    >
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="truncate text-[14px] font-semibold group-hover:text-accent">{p.name}</div>
          <div className="text-xs text-muted">Active {fmtRelative(p.last_activity_at ?? p.updated_at)}</div>
        </div>
        {p.running_count > 0 && (
          <Badge tone="accent" title={`${p.running_count} run${p.running_count === 1 ? '' : 's'} running or queued`}>
            <span className="size-1.5 animate-soft-pulse rounded-full bg-accent" />
            {p.running_count} Running
          </Badge>
        )}
      </div>
      {p.description && <p className="line-clamp-2 text-[12.5px] text-muted">{truncate(p.description, 200)}</p>}
      {/* min-h: the row keeps its height while the target names load, so the cards don't jump. */}
      <div className="flex min-h-5 min-w-0 flex-wrap items-center gap-1">
        <Target className="size-3.5 shrink-0 text-faint" aria-label="Targets" />
        {!targetsLoaded ? null : names.length === 0 ? (
          <span className="text-xs text-faint">No targets yet</span>
        ) : (
          <>
            {names.slice(0, 3).map((n, i) => (
              <Badge key={`${i}:${n}`} className="max-w-40" title={n}>
                {n}
              </Badge>
            ))}
            {names.length > 3 && <span className="text-xs text-muted">+{names.length - 3}</span>}
          </>
        )}
      </div>
      <div className="mt-auto flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-line pt-2.5 text-xs text-muted">
        <span className="inline-flex items-center gap-1" title="Runs">
          <ListChecks className="size-3.5" /> <span className="tabular">{p.run_count}</span> run{p.run_count === 1 ? '' : 's'}
        </span>
        <span className="inline-flex items-center gap-1" title="Chat sessions">
          <MessageSquare className="size-3.5" /> <span className="tabular">{p.chat_count}</span> chat{p.chat_count === 1 ? '' : 's'}
        </span>
        <span className="inline-flex items-center gap-1" title="Findings">
          <ShieldAlert className="size-3.5" /> <span className="tabular">{p.finding_count}</span> finding{p.finding_count === 1 ? '' : 's'}
        </span>
        {severities.length > 0 && (
          <span className="flex flex-wrap gap-1">
            {severities.map((s: Severity) => (
              <Badge key={s} tone={SEVERITY_TONE[s]} title={plural(p.findings_by_severity[s] ?? 0, `${s} finding`)}>
                {p.findings_by_severity[s]} {severityLabel(s)}
              </Badge>
            ))}
          </span>
        )}
      </div>
    </Link>
  )
}

/** First steps on the projects home: start a project, connect a system, write prompts. */
function GettingStarted({ targets, hasProjects, onCreate }: { targets: TargetT[]; hasProjects: boolean; onCreate: () => void }) {
  const { data: sets = [] } = usePromptSets()
  const steps: { done: boolean; label: string; hint: string; to?: string; onClick?: () => void }[] = [
    { done: hasProjects, label: 'Create a Project', hint: 'It holds the runs, chats, findings and the report of one piece of work', onClick: onCreate },
    { done: targets.length > 0, label: 'Connect a System', hint: 'Add a target to the library (OpenAI-compatible, HTTP or WebSocket chatbot, or plugin)', to: '/targets' },
    { done: sets.length > 0, label: 'Write Test Prompts (Optional)', hint: 'Create or import a prompt set, with {{variables}} if useful. Many modules bring their own data', to: '/prompt-sets' },
  ]
  return (
    <Card title="Getting Started">
      <ol className="flex flex-col gap-2">
        {steps.map((s) => {
          const body = (
            <>
              {s.done ? <CircleCheck className="mt-0.5 size-4 shrink-0 text-ok" /> : <Circle className="mt-0.5 size-4 shrink-0 text-faint" />}
              <div>
                <div className={cn('text-[13px] font-medium', s.done && 'text-muted line-through decoration-faint')}>{s.label}</div>
                <div className="text-xs text-muted">{s.hint}</div>
              </div>
            </>
          )
          return (
            <li key={s.label}>
              {s.to ? (
                <Link to={s.to} className={cn('flex gap-3 rounded-md p-1 hover:bg-surface-2', focusRing)}>
                  {body}
                </Link>
              ) : s.onClick ? (
                <button type="button" onClick={s.onClick} className={cn('flex w-full gap-3 rounded-md p-1 text-left hover:bg-surface-2', focusRing)}>
                  {body}
                </button>
              ) : (
                <div className="flex gap-3 p-1">{body}</div>
              )}
            </li>
          )
        })}
      </ol>
      {targets.length === 0 && (
        <div className="mt-3">
          <PracticeTargets />
        </div>
      )}
    </Card>
  )
}
