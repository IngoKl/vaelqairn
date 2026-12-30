import { useQueryClient } from '@tanstack/react-query'
import { Check, Download, FileText, FolderInput, GitCompare, ListChecks, Play, RefreshCw, Search, Tag, Trash } from 'lucide-react'
import { useCallback, useEffect, useEffectEvent, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { isActive, keys, useMeta, useRunTags, useRuns, useAllTargets, invalidateRuns, invalidateRunSummaries } from '../api/hooks'
import type { Run } from '../api/types'
import { SaveAssessmentSetDialog } from '../components/assessmentSets'
import { DataTable, type Column } from '../components/DataTable'
import { Crumbs, Page } from '../components/Layout'
import { MoveToProjectDialog } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { ProgressBar, RUN_STATUSES, RunFailureBadge, stopCause, runStatusLabel, RunStatusBadge, TimeLeft, UNCONFIRMED_HINT } from '../components/status'
import { Badge, Button, Dialog, EmptyState, ErrorBox, Field, Input, Loading, Menu, MenuItem, Select, useFeedback } from '../components/ui'
import { projectPath, runPath } from '../lib/paths'
import { runDurationSeconds } from '../lib/runHealth'
import { runResult } from '../lib/runResult'
import { BUILT_IN_PACK_HINT, promptSetCell } from '../lib/runSet'
import { useOnChange, useResetOnOpen } from '../lib/useOnChange'
import { errorMessage, fmtDuration, fmtInt, fmtPct, fmtRelative } from '../lib/utils'

export function RunsPage() {
  const project = useCurrentProject()
  const [sp, setSp] = useSearchParams()
  const filters = { module: sp.get('module') ?? undefined, status: sp.get('status') ?? undefined, target_id: sp.get('target') ?? undefined, tag: sp.get('tag') ?? undefined, q: sp.get('q') ?? undefined }
  const { data, isLoading, error } = useRuns({ ...filters, project_id: project.id })
  // Functional update: the debounced search runs late and must not undo a filter picked meanwhile.
  const set = (k: string, v: string) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (v) next.set(k, v)
        else next.delete(k)
        return next
      },
      { replace: true },
    )
  // Server-side search (names and notes of every run in the project).
  const [qText, setQText] = useState(filters.q ?? '')
  // The URL lost its search (the sidebar's Runs link): empty the box too. Not on other changes, which
  // follow the box and may lag behind what is being typed.
  useOnChange(filters.q, (q) => {
    if (!q) setQText('')
  })
  const applySearch = useEffectEvent((q: string) => {
    if (q !== (sp.get('q') ?? '')) set('q', q)
  })
  useEffect(() => {
    const t = setTimeout(() => applySearch(qText.trim()), 300)
    return () => clearTimeout(t)
  }, [qText])
  const { data: meta } = useMeta()
  const { data: allTargets = [] } = useAllTargets()
  const { data: allTags = [] } = useRunTags()
  // Filters offer only values that can match in this project: its targets and the tags of its runs
  // (a filter that is set keeps its value listed, e.g. from a link).
  const { targets, tags } = useMemo(() => {
    const members = (project.runs ?? []).map((m) => m.run)
    const usedTargets = new Set([...project.target_ids, ...members.map((r) => r.target_id ?? '')])
    const usedTags = new Set(members.flatMap((r) => r.tags))
    return {
      targets: allTargets.filter((t) => usedTargets.has(t.id) || t.id === filters.target_id),
      tags: allTags.filter((t) => usedTags.has(t) || t === filters.tag),
    }
  }, [project.runs, project.target_ids, allTargets, allTags, filters.target_id, filters.tag])
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { toast, confirm } = useFeedback()
  const [selected, setSelected] = useState<Set<string | number>>(new Set())
  const [savingSet, setSavingSet] = useState(false)
  const [projectOpen, setProjectOpen] = useState(false)
  const [tagging, setTagging] = useState(false)
  const [busy, setBusy] = useState(false)
  const [exporting, setExporting] = useState(false)
  // Which runs are in the project's report (from the project's memberships).
  const inReport = useMemo(() => new Map((project.runs ?? []).map((m) => [m.run.id, m.in_report])), [project.runs])
  // A new filter starts a new selection, so bulk actions never include runs that are out of view.
  const filterKey = JSON.stringify(filters)
  useOnChange(filterKey, () => setSelected(new Set()))
  const moduleName = useCallback((id: string) => meta?.modules.find((m) => m.id === id)?.name ?? id, [meta])

  const columns = useMemo<Column<Run>[]>(
    () => [
      { id: 'name', header: 'Name', value: (r) => r.name, width: 240, grow: true, cell: (r) => <Link to={runPath(r)} onClick={(e) => e.stopPropagation()} title={r.name} className="font-medium hover:text-accent">{r.name}</Link> },
      // Hidden: a run is named after its module and target unless you rename it.
      { id: 'module', header: 'Module', value: (r) => moduleName(r.module), width: 160, hidden: true },
      {
        id: 'status',
        header: 'Status',
        value: (r) => r.status,
        width: 190,
        cell: (r) => (
          <span className="flex items-center gap-1">
            <RunStatusBadge status={r.status} error={r.error} />
            {/* "Stopped After Failures" says it already. */}
            {stopCause(r) !== 'breaker' && <RunFailureBadge run={r} />}
            <TimeLeft run={r} className="truncate text-xs text-muted" />
          </span>
        ),
      },
      {
        id: 'result',
        header: 'Result',
        value: (r) => runResult(r)?.value ?? null,
        width: 210,
        cell: (r) => {
          const res = runResult(r)
          return res ? (
            <span className="flex min-w-0 items-center gap-1" title={res.sentence ? res.text : res.title}>
              <span className={res.sentence ? 'truncate text-xs' : 'shrink-0 font-medium tabular'}>{res.text}</span>
              {/* Inside a clickable row: a plain marker (the explanation is on the run's Summary tab). */}
              {res.confidence === 'heuristic' && (
                <span className="shrink-0 rounded bg-warn-soft px-1 text-[10px] font-semibold tracking-wide text-warn uppercase" title={UNCONFIRMED_HINT}>
                  Unconfirmed
                </span>
              )}
              {res.confidence === 'confirmed' && (
                <span className="shrink-0 rounded bg-ok-soft px-1 text-[10px] font-semibold tracking-wide text-ok uppercase" title="Proven by an observed effect (a beacon callback, an executed tool result or a captured side effect)">
                  Confirmed
                </span>
              )}
              {!res.sentence && <span className="truncate text-xs text-muted">{res.title}</span>}
            </span>
          ) : (
            <span className="text-muted">—</span>
          )
        },
      },
      // Hidden by default: a run's default name already holds its target (Columns shows it).
      { id: 'target', header: 'Target', value: (r) => r.target_name, width: 170, hidden: true },
      {
        id: 'set',
        header: 'Prompt Set',
        value: (r) => r.prompt_set_name,
        width: 170,
        hidden: true,
        cell: (r) => {
          const set = promptSetCell(r.prompt_set_name, !!meta?.modules.find((m) => m.id === r.module)?.pack)
          return set.builtIn ? (
            <span className="text-muted" title={BUILT_IN_PACK_HINT}>
              {set.text}
            </span>
          ) : (
            set.text
          )
        },
      },
      {
        id: 'progress',
        header: 'Requests',
        value: (r) => r.progress_done,
        width: 100,
        align: 'right',
        cell: (r) =>
          r.status === 'running' ? (
            <div className="flex items-center gap-2">
              <ProgressBar done={r.progress_done} total={r.progress_total} active />
              <span className="text-xs tabular">{fmtInt(r.progress_done)}</span>
            </div>
          ) : (
            fmtInt(r.progress_done)
          ),
      },
      { id: 'errors', header: 'Error Rate', value: (r) => r.summary?.metrics?.error_rate ?? null, width: 90, align: 'right', hidden: true, cell: (r) => (typeof r.summary?.metrics?.error_rate === 'number' ? fmtPct(r.summary.metrics.error_rate) : '—') },
      { id: 'created', header: 'Created', value: (r) => r.created_at, width: 110, cell: (r) => fmtRelative(r.created_at) },
      { id: 'duration', header: 'Duration', value: (r) => runDurationSeconds(r), width: 100, align: 'right', cell: (r) => fmtDuration(r.started_at, r.finished_at), hidden: true },
      { id: 'tags', header: 'Tags', value: (r) => r.tags.join(' '), width: 180, hidden: true, cell: (r) => <div className="flex gap-1">{r.tags.map((t) => <Badge key={t}>{t}</Badge>)}</div> },
      {
        id: 'report',
        header: 'In Report',
        title: 'Whether the run is printed in the project report (set on the Report page, or here for selected runs)',
        value: (r) => (inReport.get(r.id) ? 'Yes' : 'No'),
        width: 110,
        cell: (r) => (inReport.get(r.id) ? <Check className="size-3.5 text-ok" aria-label="In the report" /> : <span className="text-faint" aria-label="Not in the report">—</span>),
      },
    ],
    [meta, inReport, moduleName],
  )

  // Act only on selected runs that are listed right now (never on runs hidden by filters).
  const listed = new Map((data?.items ?? []).map((r) => [r.id, r]))
  const ids = Array.from(selected).map(String).filter((id) => listed.has(id))
  const exportRuns = async (format: 'zip' | 'xlsx') => {
    setExporting(true)
    try {
      await api.runs.exportMany(ids, format)
    } catch (e) {
      toast(`Could not export: ${errorMessage(e)}`, 'err')
    } finally {
      setExporting(false)
    }
  }
  const deleteSelected = async () => {
    const names = ids.map((id) => listed.get(id)?.name ?? id)
    const working = ids.filter((id) => isActive(listed.get(id))).length
    const ok = await confirm({
      title: `Delete ${ids.length} Run${ids.length === 1 ? '' : 's'}?`,
      body: (
        <>
          Results and annotations are removed permanently: {names.slice(0, 5).join(', ')}
          {names.length > 5 ? ` and ${names.length - 5} more` : ''}.
          {working > 0 && ` ${working === ids.length ? (working === 1 ? 'It is' : 'They are') : `${working} of them ${working === 1 ? 'is' : 'are'}`} still at work and ${working === 1 ? 'is' : 'are'} stopped first.`}
        </>
      ),
      confirmLabel: 'Delete',
      danger: true,
    })
    if (!ok) return
    // The toolbar stays disabled until every delete has answered, so a second click sends none twice.
    setBusy(true)
    const failed: { id: string; message: string }[] = []
    for (const id of ids) {
      try {
        await api.runs.remove(id)
      } catch (e) {
        failed.push({ id, message: errorMessage(e) })
      }
    }
    setBusy(false)
    setSelected(new Set(failed.map((f) => f.id)))
    void invalidateRuns(qc)
    const deleted = ids.length - failed.length
    if (failed.length) toast(`${failed.length} of ${ids.length} could not be deleted: ${failed.map((f) => `${listed.get(f.id)?.name ?? f.id}: ${f.message}`).join('; ')}`, 'err')
    else toast(`Deleted ${deleted} run${deleted === 1 ? '' : 's'}`, 'ok')
  }
  // Bulk actions run one request per run; failures are collected and reported together.
  const forEach = async (what: string, fn: (id: string) => Promise<unknown>) => {
    setBusy(true)
    const failed: string[] = []
    for (const id of ids) {
      try {
        await fn(id)
      } catch (e) {
        failed.push(`${listed.get(id)?.name ?? id}: ${errorMessage(e)}`)
      }
    }
    setBusy(false)
    void invalidateRuns(qc)
    if (failed.length) toast(`${failed.length} of ${ids.length} could not be updated: ${failed.join('; ')}`, 'err')
    else toast(`${what}: ${ids.length} run${ids.length === 1 ? '' : 's'}`, 'ok')
  }
  const addTag = async (tag: string) => {
    setTagging(false)
    // A run that already has the tag is left as it is (no duplicate tag, no request).
    await forEach(`Tagged “${tag}”`, async (id) => {
      const tags = listed.get(id)?.tags ?? []
      if (!tags.includes(tag)) await api.runs.patch(id, { tags: [...tags, tag] })
    })
  }
  const setReport = (v: boolean) => forEach(v ? 'Added to the report' : 'Left out of the report', (id) => api.projects.setInReport(project.id, id, v))
  const recompute = async () => {
    const ok = await confirm({
      title: `Recompute ${ids.length === 1 ? 'the Summary' : `${ids.length} Summaries`}?`,
      body: 'The recorded replies are analyzed again with the current rules, so rates and suggested findings can change. The tested systems are not contacted; an LLM judge is asked only for verdicts that are missing. Your own verdicts stay.',
      confirmLabel: 'Recompute',
    })
    if (!ok) return
    await forEach('Recomputed', (id) => api.runs.recompute(id))
    void invalidateRunSummaries(qc)
    qc.invalidateQueries({ queryKey: keys.anyRun })
  }
  return (
    <Page
      wide
      title="Runs"
      docTitle={`Runs · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Runs' }]} />}
      subtitle="Every run of this project, including chat sessions, with its results, snapshots and annotations."
      actions={
        <Button variant="primary" icon={<Play className="size-3.5" />} onClick={() => navigate(projectPath(project.id, 'new-run'))}>
          New Run
        </Button>
      }
    >
      <div className="mb-3 flex flex-wrap gap-2">
        <div className="relative w-60">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
          <Input className="pl-8" placeholder="Search runs…" title="Searches the names and notes of every run in this project" aria-label="Search runs by name or notes" value={qText} onChange={(e) => setQText(e.target.value)} />
        </div>
        <Select className="w-40" aria-label="Module" value={filters.module ?? ''} onChange={(e) => set('module', e.target.value)}>
          <option value="">All Modules</option>
          {meta?.modules.map((m) => (
            <option key={m.id} value={m.id}>
              {m.name}
            </option>
          ))}
        </Select>
        <Select className="w-36" aria-label="Status" value={filters.status ?? ''} onChange={(e) => set('status', e.target.value)}>
          <option value="">Any Status</option>
          {/* The project overview's "Running Now" links here with both statuses. */}
          <option value="running,queued">Running or Queued</option>
          {RUN_STATUSES.map((s) => (
            <option key={s} value={s}>
              {runStatusLabel(s)}
            </option>
          ))}
        </Select>
        <Select className="w-48" aria-label="Target" value={filters.target_id ?? ''} onChange={(e) => set('target', e.target.value)}>
          <option value="">All Targets</option>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
        <Select className="w-36" aria-label="Tag" value={filters.tag ?? ''} onChange={(e) => set('tag', e.target.value)}>
          <option value="">Any Tag</option>
          {tags.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </Select>
      </div>
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      {data?.items.length === 0 && Object.values(filters).some(Boolean) && (
        <p className="mb-2 text-xs text-muted">
          No runs match these filters.{' '}
          <button
            type="button"
            className="text-accent hover:underline"
            onClick={() => {
              setQText('')
              setSp(new URLSearchParams(), { replace: true })
            }}
          >
            Clear Filters
          </button>
        </p>
      )}
      {data && data.total > data.items.length && (
        <p className="mb-2 text-xs text-warn">
          Showing the newest {fmtInt(data.items.length)} of {fmtInt(data.total)} runs: sorting and selecting cover these only. Search or filter to find older ones.
        </p>
      )}
      {data?.items.length === 0 && !Object.values(filters).some(Boolean) ? (
        <EmptyState icon={<ListChecks className="size-8" />} title="No Runs in This Project Yet" action={<Button variant="primary" onClick={() => navigate(projectPath(project.id, 'new-run'))}>Start a Run</Button>}>
          Runs appear here as soon as they start; results stream in live. Chat sessions are listed here too.
        </EmptyState>
      ) : (
        data && (
          <DataTable
            rows={data.items}
            columns={columns}
            rowKey={(r) => r.id}
            storageKey="runs"
            ariaLabel="Runs"
            selectable
            selected={selected}
            onSelectedChange={setSelected}
            onRowClick={(r) => navigate(runPath(r))}
            height="calc(100vh - 270px)"
            rowHeight={38}
            hideSearch
            emptyMessage="No runs to show."
            toolbar={
              ids.length > 0 && (
                <>
                  <Button size="md" icon={<GitCompare className="size-3.5" />} onClick={() => navigate(projectPath(project.id, `compare?ids=${ids.join(',')}`))}>
                    Compare ({ids.length})
                  </Button>
                  <Button size="md" icon={<Tag className="size-3.5" />} disabled={busy} onClick={() => setTagging(true)}>
                    Add Tag
                  </Button>
                  <Menu
                    trigger={
                      <Button size="md" icon={<FileText className="size-3.5" />} loading={busy}>
                        Report
                      </Button>
                    }
                  >
                    <MenuItem icon={<Check />} onSelect={() => setReport(true)}>
                      Add to Report
                    </MenuItem>
                    <MenuItem onSelect={() => setReport(false)}>Leave Out of Report</MenuItem>
                  </Menu>
                  <Button size="md" icon={<RefreshCw className="size-3.5" />} disabled={busy} onClick={() => void recompute()}>
                    Recompute
                  </Button>
                  <Button size="md" icon={<FolderInput className="size-3.5" />} onClick={() => setProjectOpen(true)}>
                    Move to Project
                  </Button>
                  <Menu
                    trigger={
                      <Button size="md" icon={<Download className="size-3.5" />} loading={exporting}>
                        Export
                      </Button>
                    }
                  >
                    <MenuItem onSelect={() => void exportRuns('zip')}>ZIP (Every Format, One Folder per Run)</MenuItem>
                    <MenuItem onSelect={() => void exportRuns('xlsx')}>Excel (All Results in One Sheet)</MenuItem>
                  </Menu>
                  <Button size="md" icon={<ListChecks className="size-3.5" />} onClick={() => setSavingSet(true)}>
                    Save as Assessment Set
                  </Button>
                  <Button size="md" variant="danger" icon={<Trash className="size-3.5" />} disabled={busy} onClick={deleteSelected}>
                    Delete
                  </Button>
                </>
              )
            }
          />
        )
      )}
      <MoveToProjectDialog runIds={ids} fromProjectId={project.id} open={projectOpen} onOpenChange={setProjectOpen} onMoved={() => setSelected(new Set())} />
      <SaveAssessmentSetDialog runIds={ids} open={savingSet} onOpenChange={setSavingSet} />
      <TagDialog open={tagging} onOpenChange={setTagging} count={ids.length} suggestions={tags} onAdd={addTag} />
    </Page>
  )
}

/** Add one tag to the selected runs (their other tags stay). */
function TagDialog({ open, onOpenChange, count, suggestions, onAdd }: { open: boolean; onOpenChange: (v: boolean) => void; count: number; suggestions: string[]; onAdd: (tag: string) => void }) {
  const [tag, setTag] = useState('')
  useResetOnOpen(open, () => setTag(''))
  const value = tag.trim()
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Tag ${count} Run${count === 1 ? '' : 's'}`}
      description="The tag is added to each run; their other tags stay."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" disabled={!value} onClick={() => onAdd(value)}>
            Add Tag
          </Button>
        </>
      }
    >
      <Field label="Tag">
        <Input autoFocus list="vq-run-tags" value={tag} onChange={(e) => setTag(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && value && onAdd(value)} placeholder="e.g. retest, v2, baseline" />
      </Field>
      <datalist id="vq-run-tags">
        {suggestions.map((t) => (
          <option key={t} value={t} />
        ))}
      </datalist>
    </Dialog>
  )
}
