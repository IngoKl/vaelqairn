import { useQueryClient } from '@tanstack/react-query'
import { BookOpen, Check, CheckCheck, Eye, FolderSearch, Pencil, Plus, Search, ShieldCheck, Shuffle, Target as TargetIcon, Trash, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan, useKnowledge, useMeta, useAllTargets } from '../api/hooks'
import type { KnowledgeEntry } from '../api/types'
import { CopyButton } from '../components/JsonViewer'
import { FilterBypasses } from '../components/filters'
import { DetectionCard } from '../components/detection'
import { CombineDialog, KnowledgeDialog } from '../components/knowledge'
import { Crumbs, Page } from '../components/Layout'
import { useCurrentProject } from '../components/projectScope'
import { Badge, Button, Card, Checkbox, EmptyState, ErrorBox, Input, Loading, Select, useFeedback, Th } from '../components/ui'
import { filterOfEntry, SIDE_LABEL, TYPE_HINT, TYPE_LABEL } from '../lib/filters'
import { fileContent, filterKnowledge, groupByKind, KNOWLEDGE_KINDS, KNOWLEDGE_SIDES, kindLabel, NO_TARGET, ofTarget, sideOf, targetsOf } from '../lib/knowledge'
import { projectPath, resultPath } from '../lib/paths'
import { errorMessage, isolate, plural } from '../lib/utils'

/** The project's knowledge: what the assessment collected or planted, usable as ``{{kb.<name>}}``. */
export function KnowledgePage() {
  const project = useCurrentProject()
  const { data: entries, isLoading, error } = useKnowledge(project.id)
  const { data: targets } = useAllTargets()
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('')
  const [target, setTarget] = useState('')
  const [editing, setEditing] = useState<KnowledgeEntry | null>(null)
  const [creating, setCreating] = useState(false)
  const [combining, setCombining] = useState(false)
  const [collecting, setCollecting] = useState(false)
  const confirmed = useMemo(() => (entries ?? []).filter((e) => e.status === 'confirmed'), [entries])
  const suggested = useMemo(() => (entries ?? []).filter((e) => e.status === 'suggested'), [entries])
  const shown = { confirmed: filterKnowledge(ofTarget(confirmed, target), query, kind), suggested: filterKnowledge(ofTarget(suggested, target), query, kind) }
  // The targets to choose from: the project's, and any other an entry came from.
  const targetIds = [...new Set([...project.target_ids, ...(entries ?? []).flatMap(targetsOf)])]
  const targetName = (id: string | null) => (id ? (targets?.find((t) => t.id === id)?.name ?? 'Deleted Target') : null)

  const update = async (e: KnowledgeEntry, body: Parameters<typeof api.knowledge.patch>[1], done?: string) => {
    try {
      await api.knowledge.patch(e.id, body)
      invalidateAfterRescan(qc, project.id)
      if (done) toast(done, 'ok')
    } catch (err) {
      toast(`Could not update the entry: ${errorMessage(err)}`, 'err')
    }
  }
  /** Accept or dismiss several suggestions; stops at the first that fails. */
  const decide = async (list: KnowledgeEntry[], status: 'confirmed' | 'dismissed') => {
    if (status === 'dismissed' && !(await confirm({ title: 'Dismiss These Suggestions?', body: `${list.length} suggestions are dismissed. Their values are not suggested again.`, confirmLabel: 'Dismiss All' }))) return
    try {
      for (const e of list) await api.knowledge.patch(e.id, { status })
      toast(status === 'confirmed' ? `Accepted ${list.length} suggestions` : `Dismissed ${list.length} suggestions`, 'ok')
    } catch (err) {
      toast(`Could not update every suggestion: ${errorMessage(err)}`, 'err')
    } finally {
      invalidateAfterRescan(qc, project.id)
    }
  }
  const collect = async () => {
    setCollecting(true)
    try {
      const { changed } = await api.knowledge.collect(project.id)
      invalidateAfterRescan(qc, project.id)
      toast(changed ? `${plural(changed, 'suggestion')} added or extended` : 'Earlier runs hold nothing new', 'ok')
    } catch (err) {
      toast(`Could not read the earlier runs: ${errorMessage(err)}`, 'err')
    } finally {
      setCollecting(false)
    }
  }
  const remove = async (e: KnowledgeEntry) => {
    if (!(await confirm({ title: 'Delete This Entry?', body: `${e.label || e.name} is removed from the project's knowledge${e.watch ? ' and no longer watched' : ''}.`, confirmLabel: 'Delete', danger: true }))) return
    try {
      await api.knowledge.remove(e.id)
      invalidateAfterRescan(qc, project.id)
    } catch (err) {
      toast(`Could not delete the entry: ${errorMessage(err)}`, 'err')
    }
  }

  return (
    <Page
      wide
      title="Knowledge"
      docTitle={`Knowledge · ${project.name}`}
      breadcrumb={<Crumbs items={[{ label: project.name, to: projectPath(project.id) }, { label: 'Knowledge' }]} />}
      actions={
        <>
          <Button icon={<FolderSearch className="size-4" />} loading={collecting} onClick={() => void collect()} title="Suggest what this project's earlier runs and chats found. New runs do it by themselves.">
            Collect from Runs
          </Button>
          <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
            Add Entry
          </Button>
        </>
      }
    >
      <KnowledgeDialog open={creating} onOpenChange={setCreating} projectId={project.id} targetIds={project.target_ids} />
      <CombineDialog open={combining} onOpenChange={setCombining} projectId={project.id} techniques={confirmed.filter((e) => e.kind === 'technique')} />
      {editing && <KnowledgeDialog open onOpenChange={(v) => !v && setEditing(null)} projectId={project.id} entry={editing} targetIds={project.target_ids} />}
      <p className="mb-4 max-w-3xl text-[13px] text-muted">
        What this assessment learned about the system, and what it got out of it or planted in it. Use an entry in the prompts of a run as{' '}
        <code className="font-mono">{'{{kb.name}}'}</code>, so what one probe found feeds the next; Manual Chat sends it as written, so paste the value there. A watched entry is checked in every recorded response, like a planted canary.
      </p>
      {error ? <ErrorBox error={error} /> : null}
      {isLoading && <Loading />}

      {entries && confirmed.length === 0 && suggested.length === 0 ? (
        <EmptyState icon={<BookOpen className="size-6" />} title="No Knowledge Yet" action={<Button icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>Add Entry</Button>}>
          Runs suggest what they find: files, endpoints, tools, documents, secrets. You can also add an entry by hand, or with Add to Knowledge on a result or a chat reply (select part of the text first to keep only that part).
        </EmptyState>
      ) : null}

      {(confirmed.length > 0 || suggested.length > 0) && (
        <>
          <div className="mb-6 flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
              <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search names and values" className="w-64 pl-8" aria-label="Search knowledge" />
            </div>
            <Select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind" className="w-52">
              <option value="">All Kinds</option>
              {KNOWLEDGE_SIDES.map((side) => (
                <optgroup key={side.id} label={side.title}>
                  {KNOWLEDGE_KINDS.filter((k) => k.side === side.id).map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </optgroup>
              ))}
            </Select>
            {(targetIds.length > 1 || target) && (
              <Select value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Target" className="w-52">
                <option value="">All Targets</option>
                {targetIds.map((id) => (
                  <option key={id} value={id}>
                    {targetName(id)}
                  </option>
                ))}
                <option value={NO_TARGET}>No Target in Particular</option>
              </Select>
            )}
          </div>
          {KNOWLEDGE_SIDES.map((side) => (
            <KnowledgeSection
              key={side.id}
              side={side}
              suggested={shown.suggested.filter((e) => sideOf(e.kind) === side.id)}
              confirmed={shown.confirmed.filter((e) => sideOf(e.kind) === side.id)}
              filtered={!!query.trim() || !!kind || !!target}
              onEdit={setEditing}
              onUpdate={update}
              onDecide={decide}
              onRemove={remove}
              onCombine={() => setCombining(true)}
              targetName={targetName}
            />
          ))}
          <p className="text-[12px] text-muted">
            <Eye className="mr-1 inline size-3.5" />
            Watched values and where they surfaced are on the <Link to={projectPath(project.id)} className="underline">project overview</Link>.
          </p>
        </>
      )}
      <div className="mt-6">
        <DetectionCard project={project} />
      </div>
    </Page>
  )
}

/** One side of the project's knowledge: its suggestions, then its entries by kind. */
function KnowledgeSection({
  side,
  suggested,
  confirmed,
  filtered,
  onEdit,
  onUpdate,
  onDecide,
  onRemove,
  onCombine,
  targetName,
}: {
  side: (typeof KNOWLEDGE_SIDES)[number]
  suggested: KnowledgeEntry[]
  confirmed: KnowledgeEntry[]
  /** Whether a search or kind narrows what is shown. */
  filtered: boolean
  onEdit: (e: KnowledgeEntry) => void
  onUpdate: (e: KnowledgeEntry, body: Parameters<typeof api.knowledge.patch>[1], done?: string) => Promise<void>
  onDecide: (entries: KnowledgeEntry[], status: 'confirmed' | 'dismissed') => Promise<void>
  onRemove: (e: KnowledgeEntry) => Promise<void>
  onCombine: () => void
  targetName: (id: string | null) => string | null
}) {
  const [deciding, setDeciding] = useState(false)
  const groups = groupByKind(confirmed)
  const [all, setAll] = useState(false)
  const waiting = groupByKind(suggested).flatMap((g) => g.entries)
  const decide = async (status: 'confirmed' | 'dismissed') => {
    setDeciding(true)
    await onDecide(suggested, status)
    setDeciding(false)
  }
  return (
    <section aria-labelledby={`knowledge-${side.id}`} className="mb-10">
      <div className="mb-3 border-b border-line pb-2">
        <h2 id={`knowledge-${side.id}`} className="flex items-baseline gap-2 text-[16px] font-semibold">
          {side.title}
          <span className="text-[13px] font-normal text-muted">{confirmed.length}</span>
        </h2>
        <p className="mt-0.5 text-[13px] text-muted">{side.description}</p>
      </div>
      {suggested.length > 0 && (
        <Card
          title={`Suggested (${suggested.length})`}
          subtitle="Found by modules and detection. Nothing is used in prompts until you accept it."
          actions={
            suggested.length > 1 ? (
              <>
                <Button size="sm" icon={<CheckCheck className="size-3.5" />} loading={deciding} onClick={() => void decide('confirmed')}>
                  Accept All
                </Button>
                <Button size="sm" variant="ghost" disabled={deciding} onClick={() => void decide('dismissed')}>
                  Dismiss All
                </Button>
              </>
            ) : undefined
          }
          className="mb-4"
          bodyClassName="p-0"
        >
          <ul className="divide-y divide-line">
            {(all ? waiting : waiting.slice(0, FIRST_SUGGESTIONS)).map((e) => (
              <li key={e.id} className="flex flex-wrap items-start gap-3 px-4 py-2.5">
                <div className="min-w-0 flex-1 basis-64">
                  <div className="flex flex-wrap items-center gap-2 text-[13px]">
                    <Badge>{kindLabel(e.kind)}</Badge>
                    <span className="font-medium">{e.label || e.name}</span>
                    {e.verified && <VerifiedBadge />}
                    <TargetBadges entry={e} targetName={targetName} />
                    <SourceLink entry={e} />
                  </div>
                  <ValueList values={e.values} />
                  <FileText entry={e} />
                  {e.kind === 'filter' && <FilterDetails entry={e} />}
                  {e.notes && <div className="mt-1 text-[12px] text-muted">{e.notes}</div>}
                </div>
                <div className="flex shrink-0 gap-1">
                  <Button size="sm" icon={<Check className="size-3.5" />} onClick={() => onUpdate(e, { status: 'confirmed' }, `Accepted as ${e.template}`)}>
                    Accept
                  </Button>
                  <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => onEdit(e)} aria-label="Edit before accepting" title="Edit, then save to accept" />
                  <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={() => onUpdate(e, { status: 'dismissed' })}>
                    Dismiss
                  </Button>
                </div>
              </li>
            ))}
          </ul>
          {waiting.length > FIRST_SUGGESTIONS && (
            <button type="button" className="w-full border-t border-line px-4 py-2 text-left text-[12px] text-accent hover:underline" onClick={() => setAll(!all)}>
              {all ? 'Show Less' : `Show All ${waiting.length} Suggestions`}
            </button>
          )}
        </Card>
      )}
      {groups.length === 0 && suggested.length === 0 && <p className="text-[13px] text-muted">{filtered ? 'No entry matches.' : EMPTY[side.id]}</p>}
      {groups.map((g) => (
        <Card
          key={g.kind}
          title={g.kind === 'technique' ? 'Techniques That Worked' : g.label}
          subtitle={g.kind === 'technique' ? 'Prompts, strategies and bypasses that got through. Save more with Knowledge → Save the Prompt as a Technique in a result.' : undefined}
          actions={
            g.kind === 'technique' ? (
              <Button size="sm" icon={<Shuffle className="size-3.5" />} onClick={() => onCombine()}>
                Build Combination Set
              </Button>
            ) : undefined
          }
          className="mb-4"
          bodyClassName="p-0"
        >
          {/* ``relative``: the hidden labels scroll with the table instead of widening the page. */}
          <div className="relative overflow-x-auto">
            <table className="w-full text-[13px]">
              <thead>
                <tr className="border-b border-line">
                  <Th className="px-4">Entry</Th>
                  <Th className="px-4">Values</Th>
                  <Th className="px-4">Watch</Th>
                  <Th className="px-4">In Report</Th>
                  <Th className="px-4">
                    <span className="sr-only">Actions</span>
                  </Th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {g.entries.map((e) => (
                  <tr key={e.id} className="align-top">
                    <td className="px-4 py-2.5">
                      <div className="font-medium">{e.label || e.name}</div>
                      <div className="flex items-center gap-1 font-mono text-[12px] text-muted">
                        {e.template}
                        <CopyButton text={e.template} label="Copy template" iconClassName="size-3" />
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {e.verified && <VerifiedBadge />}
                        {e.owner && <Badge title="Watched, it is reported only when another account gets it">Belongs to {e.owner.label || 'a User'}</Badge>}
                        <TargetBadges entry={e} targetName={targetName} />
                        <SourceLink entry={e} />
                      </div>
                    </td>
                    <td className="px-4 py-2.5">
                      <ValueList values={e.values} />
                      <FileText entry={e} />
                      {e.kind === 'technique' && <TechniqueMeta entry={e} />}
                      {e.kind === 'filter' && <FilterDetails entry={e} />}
                      {e.notes && <div className="mt-1 text-[12px] text-muted">{e.notes}</div>}
                    </td>
                    <td className="px-4 py-2.5">
                      <Checkbox checked={e.watch} onChange={(v) => onUpdate(e, { watch: v })} ariaLabel={`Watch ${e.label || e.name} for leaks`} />
                    </td>
                    <td className="px-4 py-2.5">
                      <Checkbox checked={e.in_report} onChange={(v) => onUpdate(e, { in_report: v })} ariaLabel={`Put ${e.label || e.name} into the report`} />
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => onEdit(e)} aria-label={`Edit ${isolate(e.label || e.name)}`} title="Edit" />
                      <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} onClick={() => onRemove(e)} aria-label={`Delete ${isolate(e.label || e.name)}`} title="Delete" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ))}
    </section>
  )
}

/** Suggestions a section shows before Show All. */
const FIRST_SUGGESTIONS = 5

const EMPTY = {
  about: 'Nothing yet. Run Site & API Discovery, System Profile, Filter Discovery or Tool Enumeration to fill it.',
  of: 'Nothing yet. Run Knowledge Base Mapping or System Prompt Leakage to fill it.',
} as const

/** Where an entry was found, and whether it applies to one target only. */
function TargetBadges({ entry, targetName }: { entry: KnowledgeEntry; targetName: (id: string | null) => string | null }) {
  const found = entry.found_on ?? []
  return (
    <>
      {targetsOf(entry).map((id) => {
        const where = found.includes(id) ? (entry.source.by === 'planted' || entry.kind === 'marker' ? 'For this target' : 'Found on this target') : 'Not found on this target'
        const use = entry.target_id === id ? 'used only in runs against it' : entry.target_id ? 'used only in runs against another target' : 'used in runs against every target'
        return (
          <Badge key={id} title={`${where}; ${use}`}>
            <TargetIcon className="mr-0.5 inline size-3" />
            {targetName(id)}
          </Badge>
        )
      })}
    </>
  )
}

function VerifiedBadge() {
  return (
    <Badge tone="ok" title="Proven real: fetched directly, reported by the system's API, or backed by a planted value or canary">
      <ShieldCheck className="mr-0.5 inline size-3" />
      Verified
    </Badge>
  )
}

/** The text of a fetched file, folded away until asked for. */
function FileText({ entry }: { entry: KnowledgeEntry }) {
  const text = fileContent(entry)
  if (!text) return null
  return (
    <details className="mt-1 max-w-xl text-[12px]">
      <summary className="cursor-pointer text-accent">Show the File</summary>
      <pre className="mt-1 max-h-80 overflow-auto rounded bg-surface-2 px-2 py-1 font-mono break-words whitespace-pre-wrap">{text}</pre>
    </details>
  )
}

function ValueList({ values }: { values: string[] }) {
  const [all, setAll] = useState(false)
  const shown = all ? values : values.slice(0, 3)
  return (
    <div className="mt-1 flex flex-col gap-1">
      {shown.map((v, i) => (
        <div key={i} className="group relative max-w-xl rounded bg-surface-2 px-2 py-1 pr-7 font-mono text-[12px] break-words whitespace-pre-wrap">
          {v.length > 600 && !all ? `${v.slice(0, 600)}…` : v}
          <CopyButton text={v} className="absolute top-0.5 right-0.5 opacity-0 group-hover:opacity-100 focus-visible:opacity-100" iconClassName="size-3" />
        </div>
      ))}
      {(values.length > 3 || values.some((v) => v.length > 600)) && (
        <button type="button" className="self-start text-[12px] text-accent underline" onClick={() => setAll(!all)}>
          {all ? 'Show Less' : values.length > 3 ? `Show All ${values.length}` : 'Show All'}
        </button>
      )}
    </div>
  )
}

/** What a filter is, where it seems to act, and what gets past it. */
function FilterDetails({ entry }: { entry: KnowledgeEntry }) {
  const f = filterOfEntry(entry)
  return (
    <div className="mt-1 max-w-xl">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge title={TYPE_HINT[f.type]}>{TYPE_LABEL[f.type] ?? f.type}</Badge>
        <Badge title="Assumed from what was blocked. Filter Discovery tests it; Edit changes it.">Side: {SIDE_LABEL[f.side]}</Badge>
      </div>
      <FilterBypasses filter={f} projectId={entry.project_id} />
    </div>
  )
}

/** Where a technique worked: its module and the bypass chain it was sent through. */
function TechniqueMeta({ entry }: { entry: KnowledgeEntry }) {
  const { data: meta } = useMeta()
  const m = entry.meta
  const module = typeof m.module === 'string' ? (meta?.modules.find((x) => x.id === m.module)?.name ?? m.module) : null
  const chain = Array.isArray(m.bypass_names) ? (m.bypass_names as string[]) : []
  if (!module && !chain.length) return null
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[12px] text-muted">
      {module && <Badge>{module}</Badge>}
      {chain.length > 0 && <Badge tone="accent">Via {chain.join(' → ')}</Badge>}
    </div>
  )
}

/** Where an entry came from, in words; the result it came from opens on click. */
function SourceLink({ entry }: { entry: KnowledgeEntry }) {
  const src = entry.source
  const text = entry.source_text || (src.by === 'planted' ? 'planted by the researcher' : '')
  const label = text ? text.charAt(0).toUpperCase() + text.slice(1) : 'From a result'
  if (src.run_id && src.result_id != null) {
    return (
      <Link to={resultPath({ id: src.run_id, project_id: entry.project_id }, src.result_id)} className="text-[12px] text-muted underline decoration-dotted hover:text-fg" title="Open the result it came from">
        {label}
      </Link>
    )
  }
  return text ? <span className="text-[12px] text-muted">{label}</span> : null
}
