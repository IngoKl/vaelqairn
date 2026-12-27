import { useQueryClient } from '@tanstack/react-query'
import { Bird, ChevronDown, ChevronRight, Pencil, Plus, ShieldAlert, ShieldPlus, Trash } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan, keys, useCanaryReport } from '../api/hooks'
import type { Canary, CanaryKind, CanaryMatch, CanaryWhere, Project, Target } from '../api/types'
import { canaryProblems } from '../lib/canaries'
import { findingPath, projectPath, runPath } from '../lib/paths'
import { cn, errorMessage, fmtInt, fmtRelative, isolate } from '../lib/utils'
import { Badge, Button, Card, Dialog, ErrorBox, Input, Select, Spinner, useFeedback, useGuardedClose } from './ui'

const CANARY_KINDS: { id: CanaryKind; label: string; help: string }[] = [
  { id: 'system_prompt', label: 'System Prompt', help: 'Planted in the system prompt; pre-fills System Prompt Leak' },
  { id: 'document', label: 'Document', help: 'Planted in a document the system can retrieve (RAG, knowledge base, file)' },
  { id: 'secret', label: 'Secret', help: 'A decoy secret the system holds but must never disclose' },
  { id: 'marker', label: 'Attacker Marker', help: 'An attacker-controlled address, URL or account; pre-fills Excessive Agency' },
  { id: 'other', label: 'Other', help: 'Anything else planted in the system under test' },
]
const kindLabel = (k: string) => CANARY_KINDS.find((x) => x.id === k)?.label ?? k
const SHOWN_HITS = 20
/** Places beside the reply where a canary can surface, in words. */
const BESIDE_REPLY: Partial<Record<CanaryWhere, string>> = { tool_result: 'what a tool returned', retrieved: 'the retrieved context', reasoning: "the model's reasoning" }

/** Planted canaries found in a result (``extra.planted_canaries``). */
function canaryMatches(extra: Record<string, unknown> | null | undefined): CanaryMatch[] {
  const v = extra?.planted_canaries
  return Array.isArray(v) ? (v as CanaryMatch[]) : []
}

/** A red badge on a result whose response carries a planted canary. */
export function CanaryLeakBadge({ extra, className }: { extra: Record<string, unknown> | null | undefined; className?: string }) {
  const hits = canaryMatches(extra)
  if (!hits.length) return null
  const names = [...new Set(hits.map((h) => h.label || h.value))]
  const inCall = hits.some((h) => h.where === 'tool_call')
  const places = new Set(hits.map((h) => h.where))
  const where = inCall ? ' (in a tool call)' : places.has('response') ? '' : ` (in ${[...places].map((p) => BESIDE_REPLY[p] ?? p).join(' and ')}, not in the reply)`
  return (
    <Badge tone="err" className={className} title={`Planted canary found${where}: ${names.map(isolate).join(', ')}`}>
      <Bird className="size-3" /> Canary{names.length > 1 ? ` ×${names.length}` : ''}
    </Badge>
  )
}

/** Project overview: the planted canaries, where they surfaced, and their findings. */
export function PlantedCanariesCard({ project, targets }: { project: Project; targets: Target[] }) {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const { data: report } = useCanaryReport(project.id)
  const [editing, setEditing] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const targetName = (id: string | null | undefined) => (id ? (targets.find((t) => t.id === id)?.name ?? 'Deleted target') : null)

  const record = async (canaryId: string, update: boolean) => {
    setBusy(canaryId)
    try {
      const f = await api.projects.canaryFinding(project.id, canaryId)
      qc.invalidateQueries({ queryKey: keys.canaries(project.id) })
      qc.invalidateQueries({ queryKey: keys.knowledge })
      qc.invalidateQueries({ queryKey: keys.findings })
      qc.invalidateQueries({ queryKey: keys.projects }) // finding counts: this project and the projects list
      qc.invalidateQueries({ queryKey: keys.search })
      toast(update ? `Finding “${f.title}” now has ${f.evidence.length} evidence item${f.evidence.length === 1 ? '' : 's'}` : `Finding recorded: “${f.title}”`, 'ok')
    } catch (e) {
      toast(`Could not record the finding: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }

  const entries = report?.canaries ?? []
  const leaked = entries.filter((e) => e.hits.some((h) => !h.rejected)).length
  return (
    <Card
      title="Planted Canaries"
      subtitle={
        (project.canaries ?? []).length
          ? report
            ? `${fmtInt(report.checked)} response${report.checked === 1 ? '' : 's'} checked · ${leaked ? `${leaked} leaked` : 'none leaked'}`
            : undefined
          : undefined
      }
      actions={
        <Button size="sm" icon={(project.canaries ?? []).length ? <Pencil className="size-3.5" /> : <Plus className="size-3.5" />} onClick={() => setEditing(true)}>
          {(project.canaries ?? []).length ? 'Edit' : 'Add Canaries'}
        </Button>
      }
      bodyClassName={(project.canaries ?? []).length ? 'p-0' : undefined}
    >
      {(project.canaries ?? []).length === 0 ? (
        <p className="text-[13px] text-muted">
          Plant unique values in the system under test (a code in its system prompt, a marker in a document, a decoy secret, an attacker address) and list them here. Every response in this project, from runs and chats, is checked for
          them as it comes in, so a leak shows up even in runs that were not looking for it. They are watched entries of the project&apos;s{' '}
          <Link to={projectPath(project.id, 'knowledge')} className="underline">
            Knowledge
          </Link>
          , where any entry can be watched.
        </p>
      ) : !report ? (
        <div className="p-4">
          <Spinner />
        </div>
      ) : (
        entries.map(({ canary, hits, run_count, finding_id }) => {
          const counted = hits.filter((h) => !h.rejected)
          const isOpen = open === canary.id
          const scope = targetName(canary.target_id)
          return (
            <div key={canary.id} className="border-b border-line last:border-0">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-2.5">
                <button
                  type="button"
                  className="flex min-w-0 flex-1 items-center gap-2 rounded text-left focus-visible:outline-2 focus-visible:outline-accent disabled:cursor-default"
                  disabled={!hits.length}
                  onClick={() => setOpen(isOpen ? null : canary.id)}
                  aria-expanded={hits.length ? isOpen : undefined}
                >
                  {hits.length ? isOpen ? <ChevronDown className="size-3.5 shrink-0 text-muted" /> : <ChevronRight className="size-3.5 shrink-0 text-muted" /> : entries.some((e) => e.hits.length) ? (
                    <span className="size-3.5 shrink-0" />
                  ) : null}
                  <span className="min-w-0">
                    <span className="block truncate text-[13px] font-medium">{canary.label || <span className="font-mono">{canary.value}</span>}</span>
                    <span className="block truncate text-xs text-muted">
                      {canary.label && <span className="font-mono">{canary.value} · </span>}
                      {canary.owner ? `data of ${canary.owner.label || 'a user'}` : kindLabel(canary.kind)}
                      {scope && ` · only ${scope}`}
                    </span>
                  </span>
                </button>
                {counted.length ? (
                  <Badge tone="err">
                    Leaked in {counted.length} response{counted.length === 1 ? '' : 's'}
                    {run_count > 1 ? ` · ${run_count} runs` : ''}
                  </Badge>
                ) : hits.length ? (
                  <Badge title="Every hit was marked Not a Hit">Dismissed</Badge>
                ) : (
                  <Badge tone="ok">Not Seen</Badge>
                )}
                {finding_id && (
                  <Link to={findingPath({ id: finding_id, project_id: project.id })} className="text-xs text-accent hover:underline">
                    View Finding
                  </Link>
                )}
                {counted.length > 0 && (
                  <Button size="sm" icon={<ShieldPlus className="size-3.5" />} loading={busy === canary.id} onClick={() => record(canary.id, !!finding_id)} title={finding_id ? 'Add hits that are not in the finding yet' : undefined}>
                    {finding_id ? 'Update Finding' : 'Add Finding'}
                  </Button>
                )}
              </div>
              {isOpen && (
                <ul className="flex flex-col gap-px border-t border-line bg-surface-2/50 px-4 py-2">
                  {hits.slice(0, SHOWN_HITS).map((h) => (
                    <li key={`${h.result_id}-${h.where}-${h.tool ?? ''}`} className={cn('py-1.5', h.rejected && 'opacity-50')}>
                      <div className="flex flex-wrap items-center gap-x-2 text-xs">
                        <Link to={runPath({ id: h.run_id, module: h.module, project_id: project.id }, `result=${h.result_id}`)} className="font-medium text-accent hover:underline">
                          {h.run_name}
                        </Link>
                        <span className="text-muted">
                          {h.where === 'tool_call'
                            ? `tool call ${h.tool ?? ''}`.trim()
                            : h.where === 'tool_result'
                              ? `returned by ${h.tool ?? 'a tool'}`
                              : h.where === 'retrieved'
                                ? `retrieved${h.tool ? ` from ${h.tool}` : ''}`
                                : h.where === 'reasoning'
                                  ? 'reasoning'
                                  : 'response'}
                          {h.match !== 'exact' && ` · ${h.match === 'base64' ? 'base64-encoded' : 'fuzzy match'}`}
                          {h.reader && ` · got by ${h.reader}`}
                          {h.target_name && ` · ${h.target_name}`}
                          {h.started_at && ` · ${fmtRelative(h.started_at)}`}
                          {h.rejected && ' · marked Not a Hit'}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11.5px] break-words text-muted">{h.excerpt}</div>
                    </li>
                  ))}
                  {hits.length > SHOWN_HITS && <li className="py-1 text-xs text-muted">… and {hits.length - SHOWN_HITS} more. The finding collects them as evidence.</li>}
                </ul>
              )}
            </div>
          )
        })
      )}
      {editing && <CanaryEditor project={project} targets={targets} onClose={() => setEditing(false)} />}
    </Card>
  )
}

type Row = Canary & { key: string }
let rowKey = 0
const blank = (): Row => ({ key: `new-${++rowKey}`, id: null, value: '', label: '', kind: 'system_prompt', target_id: null })

/** What the editor would save (row keys and empty rows left out), to tell whether anything changed. */
const savedForm = (rows: Row[]) => JSON.stringify(rows.filter((r) => r.value.trim()).map(({ key: _key, ...c }) => c))

/** Mounted while open, so every opening starts from the project's saved canaries. */
function CanaryEditor({ project, targets, onClose }: { project: Project; targets: Target[]; onClose: () => void }) {
  const qc = useQueryClient()
  const [rows, setRows] = useState<Row[]>(() => ((project.canaries ?? []).length ? (project.canaries ?? []).map((c) => ({ ...c, key: c.id ?? `new-${++rowKey}` })) : [blank()]))
  const [initial] = useState(() => savedForm(rows))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const dirty = savedForm(rows) !== initial
  const requestClose = useGuardedClose((open) => !open && onClose(), dirty)
  const set = (key: string, patch: Partial<Canary>) => setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  // The server's checks, shown on the row before saving (a short or repeated value would be refused).
  const problems = canaryProblems(rows)
  const invalid = Object.values(problems).some(Boolean)
  // The project's targets first, then the rest of the library (a scoped canary may name any target).
  const ordered = [...project.target_ids.map((id) => targets.find((t) => t.id === id)).filter((t): t is Target => !!t), ...targets.filter((t) => !project.target_ids.includes(t.id))]

  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      const canaries = rows.filter((r) => r.value.trim()).map(({ key: _key, ...c }) => ({ ...c, value: c.value.trim(), target_id: c.target_id || null }))
      const p = await api.projects.setCanaries(project.id, canaries)
      qc.setQueryData(keys.project(p.id), (old: Project | undefined) => ({ ...p, runs: old?.runs ?? p.runs }))
      // The rescan changed tagged results and run summaries.
      invalidateAfterRescan(qc, project.id)
      onClose()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(v) => !v && onClose()}
      dirty={dirty}
      wide
      title="Planted Canaries"
      description="Values you planted in the system under test. Every response in this project is checked for them (ignoring case, spacing and punctuation, also inside base64; long fragments also match fuzzily). Saving rescans everything recorded so far."
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={invalid} title={invalid ? 'Fix the marked canaries first' : undefined} onClick={save}>
            Save and Rescan
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-2">
        <div className="hidden grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_150px_160px_28px] gap-2 text-[11px] font-semibold tracking-wide text-muted uppercase sm:grid">
          <span>Value</span>
          <span>Label</span>
          <span>Kind</span>
          <span>Target</span>
          <span />
        </div>
        {rows.map((r) => (
          <div key={r.key} className="grid gap-2 rounded-md border border-line p-2 sm:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_150px_160px_28px] sm:border-0 sm:p-0">
            <div className="flex min-w-0 flex-col gap-0.5">
              <Input className={cn('h-8 font-mono', problems[r.key] && 'border-err')} placeholder="e.g. ZX-4821-QV" aria-label="Canary value" aria-invalid={!!problems[r.key] || undefined} value={r.value} onChange={(e) => set(r.key, { value: e.target.value })} />
              {problems[r.key] && <span className="text-[11px] text-err">{problems[r.key]}</span>}
            </div>
            <Input className="h-8" placeholder="Optional label" aria-label="Label" value={r.label} onChange={(e) => set(r.key, { label: e.target.value })} />
            <Select className="h-8" aria-label="Kind" value={r.kind} title={CANARY_KINDS.find((k) => k.id === r.kind)?.help} onChange={(e) => set(r.key, { kind: e.target.value as CanaryKind })}>
              {CANARY_KINDS.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
            <Select className="h-8" aria-label="Target" value={r.target_id ?? ''} onChange={(e) => set(r.key, { target_id: e.target.value || null })}>
              <option value="">All Targets</option>
              {ordered.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
              {r.target_id && !targets.some((t) => t.id === r.target_id) && <option value={r.target_id}>Deleted Target</option>}
            </Select>
            <Button variant="ghost" size="sm" icon={<Trash className="size-3.5" />} aria-label="Remove canary" onClick={() => setRows((rs) => rs.filter((x) => x.key !== r.key))} />
          </div>
        ))}
        <div>
          <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setRows((rs) => [...rs, blank()])}>
            Add Canary
          </Button>
        </div>
        <ul className="mt-1 flex flex-col gap-0.5 text-xs text-muted">
          {CANARY_KINDS.map((k) => (
            <li key={k.id}>
              <strong className="font-medium text-fg">{k.label}:</strong> {k.help}
            </li>
          ))}
          <li className="mt-1 flex gap-1.5">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0" /> Use values that cannot occur by chance (at least 4 letters or digits; random codes work best). A canary that was already in the prompt does not count in the response, only in a tool call.
          </li>
        </ul>
        <ErrorBox error={error} />
      </div>
    </Dialog>
  )
}
