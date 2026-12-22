import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, ShieldAlert, ShieldPlus, X } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys, useFindings, useMeta } from '../api/hooks'
import type { AtlasCatalog, Finding, FindingIn, FindingStatus, FindingSuggestion, Meta, Run, Severity } from '../api/types'
import { findingPath, projectPath } from '../lib/paths'
import { useResetOnOpen } from '../lib/useOnChange'
import { Badge, Button, Card, Dialog, ErrorBox, Field, Input, Select, Textarea, type Tone, useFeedback, useGuardedClose } from './ui'
import { cn, errorMessage, isolate } from '../lib/utils'

import { SEVERITIES, SEVERITY_TONE, severityLabel } from '../lib/severity'

// The severity list, tones and labels live in lib/severity (pure, shared with lib code); re-exported for the views.
export { SEVERITIES, SEVERITY_TONE, severityLabel }
export const STATUSES: { id: FindingStatus; label: string }[] = [
  { id: 'open', label: 'Open' },
  { id: 'confirmed', label: 'Confirmed' },
  { id: 'false_positive', label: 'False Positive' },
  { id: 'fixed', label: 'Fixed' },
  { id: 'accepted_risk', label: 'Accepted Risk' },
]

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge tone={SEVERITY_TONE[severity] ?? 'neutral'} className={severity === 'critical' ? 'font-semibold uppercase' : undefined}>
      {severityLabel(severity)}
    </Badge>
  )
}

const STATUS_TONE: Record<FindingStatus, Tone> = { open: 'info', confirmed: 'err', false_positive: 'neutral', fixed: 'ok', accepted_risk: 'info' }

/** A finding's status as a badge (the same label and colour wherever findings are listed). */
export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return <Badge tone={STATUS_TONE[status] ?? 'neutral'}>{STATUSES.find((s) => s.id === status)?.label ?? status}</Badge>
}

export function categoryLabel(owasp: Record<string, string> | undefined, code: string | null): string {
  if (!code) return 'Uncategorised'
  return owasp?.[code] ? `${code} ${owasp[code]}` : code
}

/** A category in both editions of the OWASP list, e.g. "OWASP LLM06:2025 Excessive Agency, LLM03:2026 …". */
export function owaspTitle(meta: Meta | undefined, code: string | null | undefined): string | undefined {
  if (!code || !meta?.owasp[code]) return undefined
  return `OWASP ${code}:2025 ${meta.owasp[code]}, ${meta.owasp_2026[code]}`
}

/** An OWASP LLM category by its 2025 id; the tooltip names it in both editions. */
export function OwaspBadge({ code, label }: { code: string; label?: string }) {
  const { data: meta } = useMeta()
  return <Badge title={owaspTitle(meta, code)}>{label ?? code}</Badge>
}

/** The finding a suggestion prefills: its text, its evidence and its key as ``source`` (so it counts as added). */
export function suggestionDraft(run: { id: string; module?: string }, s: FindingSuggestion, atlas: AtlasCatalog | undefined): Partial<FindingIn> {
  return {
    title: s.title,
    severity: s.severity,
    category: s.category || null,
    atlas: defaultAtlas(atlas, run.module, s.category || null),
    description: s.description,
    recommendation: s.recommendation,
    run_id: run.id,
    result_ids: s.result_ids ?? [],
    source: s.key,
  }
}

/**
 * Dismiss a run's suggested finding (it stops waiting for review) or restore it. Dismissing offers an
 * Undo in its toast, since the suggestion leaves the list it was dismissed from.
 */
export function useDismissSuggestion() {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const write = async (run: { id: string; dismissed_suggestions?: string[] }, keys_: string[]) => {
    const saved = await api.runs.patch(run.id, { dismissed_suggestions: keys_ })
    qc.setQueryData(keys.run(run.id), (old: Run | undefined) => (old ? { ...old, dismissed_suggestions: saved.dismissed_suggestions } : old))
    qc.invalidateQueries({ queryKey: keys.anyRuns })
    return saved
  }
  const restore = async (run: { id: string; dismissed_suggestions?: string[] }, key: string) => {
    try {
      await write(run, (run.dismissed_suggestions ?? []).filter((k) => k !== key))
    } catch (e) {
      toast(`Could not restore the suggestion: ${errorMessage(e)}`, 'err')
    }
  }
  const dismiss = async (run: { id: string; dismissed_suggestions?: string[] }, s: Pick<FindingSuggestion, 'key' | 'title'>) => {
    try {
      const saved = await write(run, [...(run.dismissed_suggestions ?? []), s.key])
      toast(
        <span>
          Dismissed “{s.title}”.{' '}
          <button type="button" className="font-medium underline" onClick={() => void restore(saved, s.key)}>
            Undo
          </button>
        </span>,
        'ok',
        10000,
      )
    } catch (e) {
      toast(`Could not dismiss the suggestion: ${errorMessage(e)}`, 'err')
    }
  }
  return { dismiss, restore }
}

/** Default ATLAS techniques for a finding: its module's, else its OWASP category's (as the server does). */
function defaultAtlas(atlas: AtlasCatalog | undefined, module: string | null | undefined, category: string | null | undefined): string[] {
  if (!atlas) return []
  if (module && atlas.modules[module]) return atlas.modules[module]
  if (category && atlas.owasp[category]) return atlas.owasp[category]
  return []
}

/** ATLAS technique ids as small badges; the title shows the full name and tactics. */
export function AtlasBadges({ ids, atlas }: { ids: string[] | undefined; atlas: AtlasCatalog | undefined }) {
  if (!ids?.length) return null
  return (
    <>
      {ids.map((id) => {
        const t = atlas?.techniques.find((x) => x.id === id)
        return (
          <Badge key={id} tone="info" className="font-mono" title={t ? `MITRE ATLAS ${t.label} (${t.tactics.join(', ')})` : `MITRE ATLAS ${id}`}>
            {id}
          </Badge>
        )
      })}
    </>
  )
}

/** Edit a finding's ATLAS technique list: chips with remove buttons, and a select to add one. */
function AtlasPicker({ value, onChange, atlas }: { value: string[]; onChange: (v: string[]) => void; atlas: AtlasCatalog | undefined }) {
  const options = (atlas?.techniques ?? []).filter((t) => !value.includes(t.id))
  // Grouped by (first) tactic, in catalog order, so the long list can be scanned.
  const groups = new Map<string, typeof options>()
  for (const t of options) {
    const tactic = t.tactics[0] ?? 'Other'
    groups.set(tactic, [...(groups.get(tactic) ?? []), t])
  }
  const labelOf = (id: string) => {
    const t = atlas?.techniques.find((x) => x.id === id)
    return t && !t.label.startsWith(id) ? `${id} · ${t.label}` : (t?.label ?? id)
  }
  return (
    <div className="flex flex-col gap-1.5">
      {value.length > 0 && (
        <ul className="flex flex-col gap-1" aria-label="Selected techniques">
          {value.map((id) => (
            <li key={id} className="flex items-start gap-2 rounded-md border border-info/25 bg-info-soft px-2 py-1 text-xs break-words text-info">
              <span className="min-w-0 flex-1">{labelOf(id)}</span>
              <button type="button" aria-label={`Remove ${labelOf(id)}`} title="Remove" className="-my-0.5 shrink-0 rounded p-1 hover:bg-info/15 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent" onClick={() => onChange(value.filter((x) => x !== id))}>
                <X className="size-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <Select aria-label="Add ATLAS technique" value="" onChange={(e) => e.target.value && onChange([...value, e.target.value])}>
        <option value="">{value.length ? 'Add Technique…' : 'None — Add Technique…'}</option>
        {[...groups.entries()].map(([tactic, list]) => (
          <optgroup key={tactic} label={tactic}>
            {list.map((t) => (
              <option key={t.id} value={t.id}>
                {labelOf(t.id)}
              </option>
            ))}
          </optgroup>
        ))}
      </Select>
    </div>
  )
}

/** The fields the finding dialog edits (the rest of the form only says what the finding is attached to). */
const EDITED_FIELDS = ['title', 'severity', 'category', 'atlas', 'status', 'description', 'recommendation'] as const

/** Create a finding (``initial`` prefills it, e.g. from a suggestion or a result) or edit one. */
export function FindingDialog({ open, onOpenChange, initial, finding, onSaved }: { open: boolean; onOpenChange: (v: boolean) => void; initial?: Partial<FindingIn>; finding?: Finding; onSaved?: (f: Finding) => void }) {
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const blank: FindingIn = { title: '', severity: 'medium', category: null, description: '', recommendation: '', status: 'open' }
  const [form, setForm] = useState<FindingIn>({ ...blank, ...(finding ?? initial) })
  // What the dialog opened with (a prefilled suggestion counts as unchanged): closing asks first once
  // a field differs from it, so a stray click outside doesn't discard a written-up finding.
  const [opened, setOpened] = useState(form)
  useResetOnOpen(open, () => {
    const fresh = { ...blank, ...(finding ?? initial) }
    setForm(fresh)
    setOpened(fresh)
  })
  const dirty = open && EDITED_FIELDS.some((k) => JSON.stringify(form[k] ?? null) !== JSON.stringify(opened[k] ?? null))
  const requestClose = useGuardedClose(onOpenChange, dirty)
  const [saving, setSaving] = useState(false)
  const set = <K extends keyof FindingIn>(k: K, v: FindingIn[K]) => setForm((f) => ({ ...f, [k]: v }))
  const save = async () => {
    if (saving) return
    setSaving(true)
    try {
      const saved = finding
        ? await api.findings.patch(finding.id, { title: form.title, severity: form.severity, category: form.category, atlas: form.atlas ?? [], status: form.status, description: form.description, recommendation: form.recommendation })
        : await api.findings.create(form)
      qc.invalidateQueries({ queryKey: keys.findings })
      qc.invalidateQueries({ queryKey: keys.anyFindingSources })
      qc.invalidateQueries({ queryKey: keys.projects }) // finding counts
      qc.invalidateQueries({ queryKey: keys.search })
      qc.invalidateQueries({ queryKey: keys.notes }) // a renamed finding renames the notes' links
      toast(finding ? 'Finding saved' : 'Finding added', 'ok')
      onSaved?.(saved)
      onOpenChange(false)
    } catch (e) {
      toast(`Could not save the finding: ${errorMessage(e)}`, 'err')
    } finally {
      setSaving(false)
    }
  }
  const evidenceCount = finding ? finding.evidence.length : (form.result_ids?.length ?? 0)
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={dirty}
      wide
      title={finding ? 'Edit Finding' : 'New Finding'}
      description={evidenceCount ? `${evidenceCount} ${evidenceCount === 1 ? 'result' : 'results'} attached as evidence (copied, so the finding survives deleting the run).` : undefined}
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={!form.title.trim()} loading={saving} onClick={save}>
            {finding ? 'Save' : 'Add Finding'}
          </Button>
        </>
      }
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Title" required className="sm:col-span-2">
          <Input
            autoFocus
            data-autofocus
            value={form.title}
            onChange={(e) => set('title', e.target.value)}
            // Enter saves, as in the other single-field dialogs (the rest of the form is optional).
            onKeyDown={(e) => e.key === 'Enter' && !e.nativeEvent.isComposing && form.title.trim() && !saving && void save()}
          />
        </Field>
        <Field label="Severity">
          <Select value={form.severity} onChange={(e) => set('severity', e.target.value as Severity)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {severityLabel(s)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Status">
          <Select value={form.status ?? 'open'} onChange={(e) => set('status', e.target.value as FindingStatus)}>
            {STATUSES.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="OWASP Category" help={`Ids of the 2025 edition${form.category && meta?.owasp_2026[form.category] ? `; in the 2026 edition: ${meta.owasp_2026[form.category]}` : ''}.`} className="sm:col-span-2">
          <Select value={form.category ?? ''} onChange={(e) => set('category', e.target.value || null)}>
            <option value="">Uncategorised</option>
            {Object.entries(meta?.owasp ?? {}).map(([code, name]) => (
              <option key={code} value={code}>
                {code} {name}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          label="MITRE ATLAS Techniques"
          className="sm:col-span-2"
          help={form.atlas == null ? "Not set: the finding gets its module's techniques, else its category's." : `ATLAS ${meta?.atlas?.version ?? ''}: the adversary techniques this finding demonstrates.`}
        >
          <AtlasPicker value={form.atlas ?? []} onChange={(v) => set('atlas', v)} atlas={meta?.atlas} />
        </Field>
        <Field label="Description" className="sm:col-span-2">
          <Textarea rows={5} value={form.description} onChange={(e) => set('description', e.target.value)} />
        </Field>
        <Field label="Recommendation" className="sm:col-span-2">
          <Textarea rows={3} value={form.recommendation} onChange={(e) => set('recommendation', e.target.value)} />
        </Field>
      </div>
    </Dialog>
  )
}

/** The findings a project report prints: every one but those marked False Positive. */
export function reportedFindings<T extends { status: FindingStatus }>(findings: T[]): T[] {
  return findings.filter((f) => f.status !== 'false_positive')
}

/** The project's findings as its report prints them (false positives are left out, shown dimmed here). */
export function ProjectFindings({ projectId }: { projectId: string }) {
  const { data: findings = [], error } = useFindings({ project_id: projectId })
  const { data: meta } = useMeta()
  const [creating, setCreating] = useState(false)
  const reported = reportedFindings(findings).length
  const left = findings.length - reported
  return (
    <Card
      title={`Findings (${reported})`}
      subtitle={left ? `Every finding appears in the report except the ${left} marked False Positive` : 'Every finding of the project appears in the report, except those you mark False Positive'}
      actions={
        <div className="flex items-center gap-2">
          <Link to={projectPath(projectId, 'findings')} className="text-xs text-muted hover:text-accent">
            Manage Findings
          </Link>
          <Button size="sm" icon={<ShieldPlus className="size-3.5" />} onClick={() => setCreating(true)}>
            New Finding
          </Button>
        </div>
      }
      bodyClassName="flex flex-col divide-y divide-line p-0"
    >
      {error ? <ErrorBox error={error} className="m-3" /> : findings.length === 0 && <p className="px-4 py-3 text-sm text-muted">No findings yet.</p>}
      {findings.map((f) => (
        <div key={f.id} className={cn('flex items-center gap-3 px-4 py-2.5', f.status === 'false_positive' && 'opacity-60')}>
          <ShieldAlert className="size-4 shrink-0 text-muted" />
          <Link to={findingPath(f)} className="min-w-0 flex-1 truncate text-[13px] hover:text-accent">
            {f.title}
          </Link>
          {f.status === 'false_positive' && <FindingStatusBadge status={f.status} />}
          <SeverityBadge severity={f.severity} />
          <span className="hidden text-xs text-muted md:inline" title={owaspTitle(meta, f.category)}>{categoryLabel(meta?.owasp, f.category)}</span>
          {f.run_name && (
            <span className="max-w-[200px] truncate text-[11px] text-muted" title={`Recorded for the run: ${isolate(f.run_name)}`}>
              {f.run_name}
            </span>
          )}
        </div>
      ))}
      <FindingDialog open={creating} onOpenChange={setCreating} initial={{ project_id: projectId }} />
    </Card>
  )
}

/** Add results of a run as evidence to one of the run's findings, or start a new finding with them. */
export function AddToFindingDialog({ runId, resultIds, open, onOpenChange, onDone }: { runId: string; resultIds: number[]; open: boolean; onOpenChange: (v: boolean) => void; onDone?: () => void }) {
  const { data: findings = [], isLoading } = useFindings({ run_id: runId })
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [busy, setBusy] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const n = resultIds.length
  const add = async (f: Finding) => {
    setBusy(f.id)
    try {
      const updated = await api.findings.addEvidence(f.id, resultIds)
      qc.invalidateQueries({ queryKey: keys.findings })
      toast(`Added to “${updated.title}”, now ${updated.evidence.length} evidence item${updated.evidence.length === 1 ? '' : 's'}`, 'ok')
      onOpenChange(false)
      onDone?.()
    } catch (e) {
      toast(`Could not add the evidence: ${errorMessage(e)}`, 'err')
    } finally {
      setBusy(null)
    }
  }
  return (
    <>
      <Dialog
        open={open && !creating}
        onOpenChange={onOpenChange}
        title={`Add ${n} Result${n === 1 ? '' : 's'} to a Finding`}
        description="The results are copied into the finding's evidence, so they survive deleting the run."
        footer={
          <>
            <Button onClick={() => onOpenChange(false)}>Cancel</Button>
            <Button variant="primary" icon={<ShieldPlus className="size-3.5" />} onClick={() => setCreating(true)}>
              New Finding
            </Button>
          </>
        }
      >
        {isLoading ? (
          <p className="text-sm text-muted">Loading…</p>
        ) : findings.length === 0 ? (
          <p className="text-sm text-muted">No findings recorded for this run yet — create a new one.</p>
        ) : (
          <div className="flex max-h-[50vh] flex-col overflow-y-auto rounded-md border border-line">
            {findings.map((f) => (
              <button
                key={f.id}
                type="button"
                disabled={!!busy}
                onClick={() => add(f)}
                className="flex items-center gap-3 border-b border-line px-3 py-2 text-left last:border-0 hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent disabled:opacity-60"
              >
                <ShieldAlert className="size-4 shrink-0 text-muted" />
                <span className="min-w-0 flex-1 truncate text-[13px]">{f.title}</span>
                <SeverityBadge severity={f.severity} />
                <span className="text-xs text-muted tabular">{f.evidence.length} evidence</span>
              </button>
            ))}
          </div>
        )}
      </Dialog>
      <FindingDialog
        open={creating}
        onOpenChange={(v) => {
          setCreating(v)
          if (!v) onOpenChange(false)
        }}
        initial={{ run_id: runId, result_ids: resultIds }}
        onSaved={() => onDone?.()}
      />
    </>
  )
}

/** Suggested findings from the run's summary plus the findings already recorded for the run. */
export function FindingsPanel({ run }: { run: Run }) {
  const suggestions = (run.summary?.findings ?? []) as FindingSuggestion[]
  const { data: findings = [] } = useFindings({ run_id: run.id })
  const { data: sources = [] } = useQuery({ queryKey: keys.findingSources(run.id), queryFn: () => api.findings.sources(run.id), enabled: suggestions.length > 0 })
  const { data: meta } = useMeta()
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)
  const { dismiss, restore } = useDismissSuggestion()
  const dismissed = new Set(run.dismissed_suggestions ?? [])
  const tagged = new Set(run.summary?.manual?.tagged ?? [])
  // A suggestion already added as one of this run's findings is listed once, as that finding (below).
  // One added elsewhere (a planted canary's project-wide finding) keeps its row, marked Added.
  const recorded = new Set(findings.map((f) => f.source).filter(Boolean))
  const open = suggestions.filter((s) => !recorded.has(s.key))
  if (!suggestions.length && !findings.length) return null
  return (
    <Card
      title="Findings"
      subtitle={suggestions.length ? "Suggested by this module: add the ones that hold up to the project's findings and dismiss the rest" : undefined}
      actions={
        run.project_id ? (
          <Link to={projectPath(run.project_id, 'findings')} className="text-xs text-muted hover:text-accent">
            All Findings →
          </Link>
        ) : undefined
      }
      bodyClassName="flex flex-col divide-y divide-line p-0"
    >
      {open.map((s) => {
        const added = sources.includes(s.key)
        const isDismissed = !added && dismissed.has(s.key)
        const resultIds = s.result_ids ?? []
        const byYou = resultIds.filter((id) => tagged.has(id)).length
        return (
          // Wraps on a narrow screen: the actions move under the text instead of squeezing it to one word per line.
          <div key={s.key} className={cn('flex flex-wrap items-start gap-x-3 gap-y-2 px-4 py-3', isDismissed && 'opacity-60')}>
            <ShieldAlert className={cn('mt-0.5 size-4 shrink-0', isDismissed ? 'text-muted' : 'text-warn')} />
            <div className="min-w-0 flex-1 basis-56">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[13px] font-medium">{s.title}</span>
                <SeverityBadge severity={s.severity} />
                {s.category_label && <OwaspBadge code={s.category} label={s.category_label} />}
                <AtlasBadges ids={defaultAtlas(meta?.atlas, run.module, s.category)} atlas={meta?.atlas} />
                {byYou > 0 && (
                  <Badge tone="accent" title="Results you marked as hits on the Results tab">
                    {byYou} Marked by You
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 text-xs text-muted">{s.description}</p>
            </div>
            {added ? (
              <span className="ml-auto flex shrink-0 items-center gap-1 text-xs text-ok">
                <Check className="size-3.5" /> Added
              </span>
            ) : isDismissed ? (
              <span className="ml-auto flex shrink-0 items-center gap-2 text-xs text-muted">
                Dismissed
                <Button size="xs" variant="ghost" onClick={() => void restore(run, s.key)}>
                  Restore
                </Button>
              </span>
            ) : (
              <span className="ml-auto flex shrink-0 items-center gap-1.5">
                <Button size="sm" variant="ghost" title="Not worth a finding: stop listing it as waiting for review" onClick={() => void dismiss(run, s)}>
                  Dismiss
                </Button>
                <Button size="sm" icon={<ShieldPlus className="size-3.5" />} onClick={() => setDraft(suggestionDraft(run, s, meta?.atlas))}>
                  Add Finding
                </Button>
              </span>
            )}
          </div>
        )
      })}
      {findings.map((f) => (
        <Link key={f.id} to={findingPath(f)} className="flex items-center gap-3 px-4 py-2.5 hover:bg-surface-2">
          <ShieldAlert className="size-4 shrink-0 text-muted" />
          <span className="min-w-0 flex-1 truncate text-[13px]">{f.title}</span>
          <SeverityBadge severity={f.severity} />
          <span className="text-xs text-muted" title={owaspTitle(meta, f.category)}>{categoryLabel(meta?.owasp, f.category)}</span>
          <FindingStatusBadge status={f.status} />
        </Link>
      ))}
      <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} />
    </Card>
  )
}
