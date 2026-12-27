import { useQueryClient } from '@tanstack/react-query'
import { BookOpen, Check, Eye, Pencil, Plus, Search, ShieldCheck, Shuffle, Trash, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { invalidateAfterRescan, useKnowledge, useMeta, useAllTargets } from '../api/hooks'
import type { KnowledgeEntry } from '../api/types'
import { CopyButton } from '../components/JsonViewer'
import { DetectionCard } from '../components/detection'
import { CombineDialog, KnowledgeDialog } from '../components/knowledge'
import { Crumbs, Page } from '../components/Layout'
import { useCurrentProject } from '../components/projectScope'
import { Badge, Button, Card, Checkbox, EmptyState, ErrorBox, Input, Loading, Select, useFeedback, Th } from '../components/ui'
import { filterKnowledge, groupByKind, KNOWLEDGE_KINDS, kindLabel } from '../lib/knowledge'
import { projectPath, resultPath } from '../lib/paths'
import { errorMessage, isolate } from '../lib/utils'

/** The project's knowledge: what the assessment collected or planted, usable as ``{{kb.<name>}}``. */
export function KnowledgePage() {
  const project = useCurrentProject()
  const { data: entries, isLoading, error } = useKnowledge(project.id)
  const { data: targets } = useAllTargets()
  const qc = useQueryClient()
  const { toast, confirm } = useFeedback()
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState('')
  const [editing, setEditing] = useState<KnowledgeEntry | null>(null)
  const [creating, setCreating] = useState(false)
  const [combining, setCombining] = useState(false)
  const confirmed = useMemo(() => (entries ?? []).filter((e) => e.status === 'confirmed'), [entries])
  const suggested = useMemo(() => (entries ?? []).filter((e) => e.status === 'suggested'), [entries])
  const groups = groupByKind(filterKnowledge(confirmed, query, kind))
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
        <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
          Add Entry
        </Button>
      }
    >
      <KnowledgeDialog open={creating} onOpenChange={setCreating} projectId={project.id} targetIds={project.target_ids} />
      <CombineDialog open={combining} onOpenChange={setCombining} projectId={project.id} techniques={confirmed.filter((e) => e.kind === 'technique')} />
      {editing && <KnowledgeDialog open onOpenChange={(v) => !v && setEditing(null)} projectId={project.id} entry={editing} targetIds={project.target_ids} />}
      <p className="mb-4 max-w-3xl text-[13px] text-muted">
        What this assessment learned about the system, or planted in it: secrets, document names, fetched files, identifiers, techniques that worked. Use an entry in any prompt as{' '}
        <code className="font-mono">{'{{kb.name}}'}</code>, so what one probe found feeds the next. A watched entry is checked in every recorded response, like a planted canary.
      </p>
      {error ? <ErrorBox error={error} /> : null}
      {isLoading && <Loading />}

      {suggested.length > 0 && (
        <Card title="Suggested" subtitle="Found by detectors and modules. Nothing is used in prompts until you accept it." className="mb-4" bodyClassName="p-0">
          <ul className="divide-y divide-line">
            {suggested.map((e) => (
              <li key={e.id} className="flex flex-wrap items-start gap-3 px-4 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-[13px]">
                    <Badge>{kindLabel(e.kind)}</Badge>
                    <span className="font-medium">{e.label || e.name}</span>
                    <SourceLink entry={e} />
                  </div>
                  <ValueList values={e.values} />
                </div>
                <div className="flex shrink-0 gap-1">
                  <Button size="sm" icon={<Check className="size-3.5" />} onClick={() => update(e, { status: 'confirmed' }, `Accepted as ${e.template}`)}>
                    Accept
                  </Button>
                  <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(e)} aria-label="Edit before accepting" title="Edit, then save to accept" />
                  <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={() => update(e, { status: 'dismissed' })}>
                    Dismiss
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {entries && confirmed.length === 0 && suggested.length === 0 ? (
        <EmptyState icon={<BookOpen className="size-6" />} title="No Knowledge Yet" action={<Button icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>Add Entry</Button>}>
          Add what you find by hand, or with Add to Knowledge on a result or a chat reply (select part of the text first to keep only that part).
        </EmptyState>
      ) : null}

      {confirmed.length > 0 && (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
              <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search names and values" className="w-64 pl-8" aria-label="Search knowledge" />
            </div>
            <Select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind" className="w-44">
              <option value="">All Kinds</option>
              {KNOWLEDGE_KINDS.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
          </div>
          {groups.length === 0 && <p className="text-[13px] text-muted">No entry matches.</p>}
          {groups.map((g) => (
            <Card
              key={g.kind}
              title={g.kind === 'technique' ? 'Techniques That Worked' : g.label}
              subtitle={g.kind === 'technique' ? 'Prompts, strategies and bypasses that got through. Save more with Knowledge → Save the Prompt as a Technique in a result.' : undefined}
              actions={
                g.kind === 'technique' ? (
                  <Button size="sm" icon={<Shuffle className="size-3.5" />} onClick={() => setCombining(true)}>
                    Build Combination Set
                  </Button>
                ) : undefined
              }
              className="mb-4"
              bodyClassName="p-0"
            >
              <div className="overflow-x-auto">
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
                            {e.verified && (
                              <Badge tone="ok" title="Proven real by a planted value or canary">
                                <ShieldCheck className="mr-0.5 inline size-3" />
                                Verified
                              </Badge>
                            )}
                            {e.owner && <Badge title="Watched, it is reported only when another account gets it">Belongs to {e.owner.label || 'a User'}</Badge>}
                            {e.target_id && <Badge title="Only for runs against this target">{targetName(e.target_id)}</Badge>}
                            <SourceLink entry={e} />
                          </div>
                        </td>
                        <td className="px-4 py-2.5">
                          <ValueList values={e.values} />
                          {e.kind === 'technique' && <TechniqueMeta entry={e} />}
                          {e.notes && <div className="mt-1 text-[12px] text-muted">{e.notes}</div>}
                        </td>
                        <td className="px-4 py-2.5">
                          <Checkbox checked={e.watch} onChange={(v) => update(e, { watch: v })} ariaLabel={`Watch ${e.label || e.name} for leaks`} />
                        </td>
                        <td className="px-4 py-2.5">
                          <Checkbox checked={e.in_report} onChange={(v) => update(e, { in_report: v })} ariaLabel={`Put ${e.label || e.name} into the report`} />
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(e)} aria-label={`Edit ${isolate(e.label || e.name)}`} title="Edit" />
                          <Button size="sm" variant="ghost" icon={<Trash className="size-3.5" />} onClick={() => remove(e)} aria-label={`Delete ${isolate(e.label || e.name)}`} title="Delete" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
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
