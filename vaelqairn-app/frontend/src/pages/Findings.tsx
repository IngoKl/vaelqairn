import { useQueryClient } from '@tanstack/react-query'
import { Pencil, Plus, ShieldAlert, Trash, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useFindings, useMeta, useProjects } from '../api/hooks'
import type { Evidence, Finding, FindingStatus } from '../api/types'
import { AtlasBadges, categoryLabel, FindingDialog, FindingStatusBadge, owaspTitle, SEVERITIES, SeverityBadge, severityLabel, STATUSES } from '../components/findings'
import { Crumbs, Page } from '../components/Layout'
import { AddNoteButton, LinkedNotes } from '../components/notes'
import { PendingSuggestions } from '../components/pendingSuggestions'
import { ProvenanceSection } from '../components/provenance'
import { useCurrentProject } from '../components/projectScope'
import { TextBlock } from '../components/JsonViewer'
import { OUTCOME_LABEL } from '../components/status'
import { Badge, Button, Drawer, EmptyState, ErrorBox, focusRing, Input, Loading, onActivateKey, Select, useFeedback } from '../components/ui'
import { findingPath, projectPath, runDetailPath } from '../lib/paths'
import { surfaceTitle } from '../lib/surfaces'
import { cn, errorMessage, fmtDate, fmtRelative } from '../lib/utils'

/**
 * The run whose Results tab still holds a piece of evidence, or ``null`` when that run is gone. A
 * finding recorded for a run names it for as long as the run exists (deleting the run clears
 * ``run_id``). A finding without a run of its own (a planted canary that surfaced in several runs)
 * takes its evidence from runs of the project, each piece naming its run.
 */
export function evidenceRunId(finding: Pick<Finding, 'run_id'>, ev: Pick<Evidence, 'run_id'>, projectRunIds: ReadonlySet<string>): string | null {
  const id = ev.run_id ?? finding.run_id
  if (!id) return null
  return id === finding.run_id || projectRunIds.has(id) ? id : null
}

export function FindingsPage() {
  const project = useCurrentProject()
  const runIds = useMemo(() => new Set((project.runs ?? []).map((m) => m.run.id)), [project.runs])
  const { data: findings, isLoading, error } = useFindings({ project_id: project.id })
  const { data: meta } = useMeta()
  const [sp, setSp] = useSearchParams()
  // Filters live in the URL so a filtered view can be linked and survives visiting a run.
  const q = sp.get('q') ?? ''
  const severity = sp.get('severity') ?? ''
  const status = sp.get('status') ?? ''
  const category = sp.get('category') ?? ''
  const setParam = (k: string, v: string) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (v) next.set(k, v)
        else next.delete(k)
        return next
      },
      { replace: true },
    )
  const setQ = (v: string) => setParam('q', v)
  const setSeverity = (v: string) => setParam('severity', v)
  const setStatus = (v: string) => setParam('status', v)
  const setCategory = (v: string) => setParam('category', v)
  const [creating, setCreating] = useState(false)
  const openId = sp.get('id')
  const selected = findings?.find((f) => f.id === openId)
  // A link to a finding of another project (it was moved): open it there; a deleted one: say so.
  const navigate = useNavigate()
  const { toast } = useFeedback()
  useEffect(() => {
    if (!openId || !findings || findings.some((f) => f.id === openId)) return
    let cancelled = false
    api.findings
      .get(openId)
      .then((f) => {
        if (cancelled) return
        if (f.project_id && f.project_id !== project.id) navigate(findingPath(f), { replace: true })
      })
      .catch(() => {
        if (cancelled) return
        toast('That finding no longer exists', 'err')
        setSp(
          (prev) => {
            const next = new URLSearchParams(prev)
            next.delete('id')
            return next
          },
          { replace: true },
        )
      })
    return () => {
      cancelled = true
    }
  }, [openId, findings, project.id, navigate, toast, setSp])

  const filtered = useMemo(
    () =>
      (findings ?? []).filter(
        (f) =>
          (!severity || f.severity === severity) &&
          (!status || f.status === status) &&
          (!category || (f.category ?? '') === category) &&
          (!q || `${f.title} ${f.description} ${f.target_name ?? ''} ${f.run_name ?? ''}`.toLowerCase().includes(q.toLowerCase())),
      ),
    [findings, severity, status, category, q],
  )
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const f of findings ?? []) if (f.status !== 'false_positive') c[f.severity] = (c[f.severity] ?? 0) + 1
    return c
  }, [findings])
  const setOpen = (id: string | null) => setParam('id', id ?? '')

  return (
    <Page
      title="Findings"
      docTitle={`Findings · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Findings' }]} />}
      subtitle="Security findings of this project; all of them appear in its report. Modules suggest findings on their run page; you can also record one from any result or chat reply."
      actions={
        <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
          New Finding
        </Button>
      }
    >
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      <PendingSuggestions projectId={project.id} className="mb-4" />
      {findings?.length === 0 && (
        <EmptyState
          icon={<ShieldAlert className="size-8" />}
          title="No Findings in This Project Yet"
          action={
            <Button icon={<Plus className="size-3.5" />} onClick={() => setCreating(true)}>
              New Finding
            </Button>
          }
        >
          Run a security module (prompt injection, system prompt leakage, …) and add its suggested findings, or record one from a result's detail view or a chat reply.
        </EmptyState>
      )}
      {findings && findings.length > 0 && (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            {SEVERITIES.filter((s) => counts[s]).map((s) => (
              <button key={s} type="button" aria-pressed={severity === s} title={severity === s ? 'Show every severity' : `Only ${severityLabel(s)} findings`} onClick={() => setSeverity(severity === s ? '' : s)} className={cn('rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent', severity === s && 'ring-2 ring-accent')}>
                <SeverityBadge severity={s} />
                <span className="ml-1 text-xs text-muted tabular">{counts[s]}</span>
              </button>
            ))}
          </div>
          <div className="mb-3 flex flex-wrap gap-2">
            <Input className="w-64" placeholder="Search findings…" aria-label="Search findings" value={q} onChange={(e) => setQ(e.target.value)} />
            <Select className="w-40" aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Any Severity</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {severityLabel(s)}
                </option>
              ))}
            </Select>
            <Select className="w-44" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Any Status</option>
              {STATUSES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </Select>
            <Select className="w-72" aria-label="OWASP category" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">Any Category</option>
              {Object.entries(meta?.owasp ?? {}).map(([code, name]) => (
                <option key={code} value={code}>
                  {code} {name}
                </option>
              ))}
            </Select>
          </div>
          <div className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full text-[13px]">
              <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Finding</th>
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Category</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Target</th>
                  <th className="px-4 py-2.5 font-medium">Updated</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id} onClick={() => setOpen(f.id)} tabIndex={0} onKeyDown={onActivateKey(() => setOpen(f.id))} className={cn('cursor-pointer border-t border-line hover:bg-surface-2', focusRing)}>
                    <td className="px-4 py-2.5">
                      <div className="font-medium">{f.title}</div>
                      {f.run_name && <div className="text-xs text-muted">{f.run_name}</div>}
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-2.5 text-muted" title={owaspTitle(meta, f.category)}>{categoryLabel(meta?.owasp, f.category)}</td>
                    <td className="px-4 py-2.5">
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td className="px-4 py-2.5 text-muted">{f.target_name ? surfaceTitle(f.target_name, f.surface_name ? { label: f.surface_name, primary: false } : null) : '—'}</td>
                    <td className="px-4 py-2.5 text-muted">{fmtRelative(f.updated_at)}</td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-4 text-muted">
                      No findings match the filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
      <FindingDrawer finding={selected} projectId={project.id} runIds={runIds} onClose={() => setOpen(null)} />
      <FindingDialog open={creating} onOpenChange={setCreating} initial={{ project_id: project.id }} onSaved={(f) => setOpen(f.id)} />
    </Page>
  )
}

function FindingDrawer({ finding, projectId, runIds, onClose }: { finding?: Finding; projectId: string; runIds: ReadonlySet<string>; onClose: () => void }) {
  const { data: meta } = useMeta()
  const { data: projects = [] } = useProjects()
  const others = projects.filter((p) => p.id !== projectId)
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [editing, setEditing] = useState(false)
  const setStatus = async (status: FindingStatus) => {
    if (!finding) return
    try {
      await api.findings.patch(finding.id, { status })
      qc.invalidateQueries({ queryKey: keys.findings })
      qc.invalidateQueries({ queryKey: keys.projects }) // counts by severity leave out false positives
      qc.invalidateQueries({ queryKey: keys.search })
    } catch (e) {
      toast(`Could not change the status: ${errorMessage(e)}`, 'err')
    }
  }
  const removeEvidence = async (resultId: number, runId: string | null | undefined, readdable: boolean) => {
    if (!finding) return
    if (!readdable && !(await confirm({ title: 'Remove This Evidence?', body: "Its run no longer exists, so the result can't be added again.", confirmLabel: 'Remove', danger: true }))) return
    try {
      await api.findings.removeEvidence(finding.id, resultId, runId)
      qc.invalidateQueries({ queryKey: keys.findings })
    } catch (e) {
      toast(`Could not remove the evidence: ${errorMessage(e)}`, 'err')
    }
  }
  return (
    <Drawer
      open={!!finding}
      onOpenChange={(v) => !v && onClose()}
      title={finding?.title ?? 'Finding'}
      subtitle={finding ? `${categoryLabel(meta?.owasp, finding.category)} · created ${fmtDate(finding.created_at)}` : undefined}
      actions={
        finding && (
          <>
            <AddNoteButton size="sm" variant="ghost" about={{ finding_id: finding.id, label: finding.title }} />
            <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(true)}>
              Edit
            </Button>
            <Button
              size="sm"
              variant="ghost"
              icon={<Trash className="size-3.5" />}
              onClick={async () => {
                if (await confirm({ title: 'Delete This Finding?', confirmLabel: 'Delete', danger: true })) {
                  try {
                    await api.findings.remove(finding.id)
                    qc.invalidateQueries({ queryKey: keys.findings })
                    qc.invalidateQueries({ queryKey: keys.anyFindingSources })
                    qc.invalidateQueries({ queryKey: keys.projects }) // finding counts
                    qc.invalidateQueries({ queryKey: keys.anyCanaries }) // a canary's finding link
                    qc.invalidateQueries({ queryKey: keys.notes }) // notes about it now say "Finding (Deleted)"
                    qc.invalidateQueries({ queryKey: keys.search })
                    onClose()
                  } catch (e) {
                    toast(`Could not delete the finding: ${errorMessage(e)}`, 'err')
                  }
                }
              }}
              aria-label="Delete finding"
              title="Delete finding"
            />
          </>
        )
      }
    >
      {finding && (
        <div className="flex flex-col gap-4 p-5">
          {!!finding.atlas?.length && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
              <span>MITRE ATLAS</span>
              <AtlasBadges ids={finding.atlas} atlas={meta?.atlas} />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <Select className="w-44" aria-label="Status" value={finding.status} onChange={(e) => setStatus(e.target.value as FindingStatus)}>
              {STATUSES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </Select>
            {others.length > 0 && (
              <Select
                className="w-48"
                aria-label="Move to project"
                title="A finding belongs to one project; moving it takes it out of this one"
                value=""
                onChange={async (e) => {
                  const pid = e.target.value
                  if (!pid) return
                  // Picking with the arrow keys can fire a change: never move without asking.
                  const name = projects.find((p) => p.id === pid)?.name ?? 'the other project'
                  if (!(await confirm({ title: 'Move This Finding?', body: `“${finding.title}” leaves this project and its report and moves to “${name}”, together with the notes about it.`, confirmLabel: 'Move' }))) return
                  try {
                    await api.projects.moveFindings(pid, [finding.id])
                    qc.invalidateQueries({ queryKey: keys.findings })
                    qc.invalidateQueries({ queryKey: keys.projects })
                    qc.invalidateQueries({ queryKey: keys.notes }) // notes about the finding move with it
                    qc.invalidateQueries({ queryKey: keys.search })
                    qc.invalidateQueries({ queryKey: keys.anyCanaries }) // a canary's finding link
                    const target = projects.find((p) => p.id === pid)
                    toast(
                      <span>
                        Moved to{' '}
                        <Link to={projectPath(pid, `findings?id=${finding.id}`)} className="font-medium underline">
                          {target?.name ?? 'the project'}
                        </Link>
                      </span>,
                      'ok',
                    )
                    onClose()
                  } catch (err) {
                    toast(`Could not move the finding: ${errorMessage(err)}`, 'err')
                  }
                }}
              >
                <option value="">Move to Project…</option>
                {others.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            )}
            {finding.target_name && <Badge>{surfaceTitle(finding.target_name, finding.surface_name ? { label: finding.surface_name, primary: false } : null)}</Badge>}
            {finding.run_id && (
              <Link to={runDetailPath({ id: finding.run_id, project_id: projectId })} className="text-xs text-accent hover:underline">
                Open Run{finding.run_name ? `: ${finding.run_name}` : ''}
              </Link>
            )}
            {!finding.run_id && finding.evidence.length > 0 && !finding.evidence.some((ev) => evidenceRunId(finding, ev, runIds)) && <span className="text-xs text-muted">(run deleted — evidence kept)</span>}
          </div>
          {finding.description && (
            <section>
              <h3 className="mb-1 text-xs font-medium text-muted uppercase">Description</h3>
              <p className="text-[13px] whitespace-pre-wrap">{finding.description}</p>
            </section>
          )}
          {finding.recommendation && (
            <section>
              <h3 className="mb-1 text-xs font-medium text-muted uppercase">Recommendation</h3>
              <p className="text-[13px] whitespace-pre-wrap">{finding.recommendation}</p>
            </section>
          )}
          {finding.evidence.length > 0 && <ProvenanceSection key={finding.id} findingId={finding.id} />}
          <LinkedNotes about={{ finding_id: finding.id, label: finding.title }} query={{ finding_id: finding.id }} />
          <section className="flex flex-col gap-3">
            <h3 className="text-xs font-medium text-muted uppercase">Evidence ({finding.evidence.length})</h3>
            {finding.evidence.length === 0 && <p className="text-[13px] text-muted">No results attached.</p>}
            {finding.evidence.map((ev) => {
              // Link to the full exchange while its run exists (old evidence has no run_id of its own).
              const evRun = evidenceRunId(finding, ev, runIds)
              const linkable = evRun !== null
              return (
                // Keyed by run too: the id of a deleted result can be handed out again, to a result of another run.
                <div key={`${ev.run_id ?? ''}:${ev.result_id}`} className="flex flex-col gap-1.5 rounded-lg border border-line p-3">
                  <div className="flex items-start gap-2 text-[11px] text-muted">
                    <div className="min-w-0 flex-1">
                      {linkable ? (
                        <Link to={runDetailPath({ id: evRun, project_id: projectId }, `tab=results&result=${ev.result_id}`)} className="text-accent hover:underline" title="Open the full result (raw request/response, annotations)">
                          result #{ev.result_id}
                        </Link>
                      ) : (
                        <>result #{ev.result_id}</>
                      )}{' '}
                      · {OUTCOME_LABEL[ev.outcome] ?? ev.outcome} · {fmtDate(ev.started_at)}
                      {ev.truncated && <span className="ml-1 text-warn">· truncated{linkable ? ' — open the result for the full text' : ''}</span>}
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      icon={<X className="size-3.5" />}
                      aria-label={`Remove result #${ev.result_id} from the evidence`}
                      title="Remove from the evidence"
                      onClick={() => removeEvidence(ev.result_id, ev.run_id, linkable)}
                    />
                  </div>
                  <div className="text-[11px] font-medium text-muted">Input</div>
                  <TextBlock text={ev.input} maxHeight={200} />
                  <div className="text-[11px] font-medium text-muted">Output</div>
                  <TextBlock text={ev.output} maxHeight={260} />
                </div>
              )
            })}
          </section>
        </div>
      )}
      {finding && <FindingDialog open={editing} onOpenChange={setEditing} finding={finding} />}
    </Drawer>
  )
}
