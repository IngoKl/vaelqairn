/** Reviewing a suggested finding: its evidence first, then the decision to add or dismiss it. */
import { skipToken, useQuery } from '@tanstack/react-query'
import { ChevronDown, ChevronLeft, ChevronRight, ExternalLink, ShieldPlus } from 'lucide-react'
import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { keys, useMeta } from '../api/hooks'
import type { FindingIn, Provenance, Result, SuggestionGroup } from '../api/types'
import { runPath } from '../lib/paths'
import { severityLabel } from '../lib/severity'
import { groupRuns, neighbourOf } from '../lib/suggestions'
import { plural } from '../lib/utils'
import { FindingDialog, OwaspBadge, SeverityBadge, suggestionDraft, useSuggestionActions } from './findings'
import { EvidenceItem, ProvenanceView } from './provenance'
import { ResultDrawer, resultStub } from './resultDrawer'
import { Badge, Button, Drawer, ErrorBox, Loading } from './ui'

/** The evidence that is still recorded, as rows the result drawer can page through (one run at a time). */
function rowsOf(evidence: Provenance, runId: string): Result[] {
  return evidence.items.flatMap((i) => (i.run_id === runId && i.result_id != null ? [resultStub({ id: i.result_id, run_id: runId, seq: i.seq ?? 0 })] : []))
}

/**
 * The review drawer for the suggestion ``openId`` of ``groups``, which its arrows page through. After a
 * decision it goes on with the next one.
 */
export function SuggestionReview({ projectId, groups, openId, onOpen }: { projectId: string; groups: SuggestionGroup[]; openId: string | null; onOpen: (id: string | null) => void }) {
  const { data: meta } = useMeta()
  const { dismiss, attach } = useSuggestionActions(projectId)
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)
  // The rows as they were when a result was opened: a verdict given there rebuilds the evidence, and the
  // drawer must stay on its result.
  const [result, setResult] = useState<{ runId: string; rows: Result[]; index: number } | null>(null)
  const [how, setHow] = useState(false)
  const at = groups.findIndex((g) => g.id === openId)
  const group = at < 0 ? undefined : groups[at]
  const { data, isLoading, error } = useQuery({
    // The results too: a verdict changed from here changes what the suggestion rests on.
    queryKey: keys.suggestionEvidence(projectId, group?.id, group?.draft.result_ids),
    queryFn: group ? () => api.findings.suggestionEvidence(projectId, group.id) : skipToken,
    // The same suggestion keeps its evidence on screen while it is fetched again.
    placeholderData: (previous, query) => (query?.queryKey[2] === group?.id ? previous : undefined),
  })
  const openResult = (evidence: Provenance, runId: string, id: number) => {
    const rows = rowsOf(evidence, runId)
    setResult({ runId, rows, index: rows.findIndex((r) => r.id === id) })
  }
  const next = () => onOpen(neighbourOf(groups, openId))
  const runs = group ? groupRuns(group) : []
  return (
    <>
      <Drawer
        open={!!openId}
        onOpenChange={(v) => !v && onOpen(null)}
        title={group?.title ?? 'Suggested Finding'}
        subtitle={group ? ['Suggested Finding', group.target_name, groups.length > 1 && `${at + 1} of ${groups.length}`].filter(Boolean).join(' · ') : undefined}
        actions={
          groups.length > 1 && (
            <>
              <Button size="sm" variant="ghost" icon={<ChevronLeft className="size-4" />} disabled={at <= 0} onClick={() => onOpen(groups[at - 1].id)} aria-label="Previous suggestion" title="Previous" />
              <Button size="sm" variant="ghost" icon={<ChevronRight className="size-4" />} disabled={at < 0 || at >= groups.length - 1} onClick={() => onOpen(groups[at + 1].id)} aria-label="Next suggestion" title="Next" />
            </>
          )
        }
      >
        {!group ? (
          <p className="p-5 text-[13px] text-muted">This is no longer suggested: it was decided, or none of its results counts as a hit any more.</p>
        ) : (
          <div key={group.id} className="flex min-h-full flex-col">
            <div className="flex flex-1 flex-col gap-4 p-5">
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={group.severity} />
                  {group.draft.category && <OwaspBadge code={group.draft.category} label={meta?.owasp[group.draft.category] ? `${group.draft.category} ${meta.owasp[group.draft.category]}` : undefined} />}
                  {group.dismissed_as && <Badge tone="warn">Dismissed Earlier as {severityLabel(group.dismissed_as)}</Badge>}
                </div>
                <p className="text-[13px] whitespace-pre-wrap">{group.draft.description}</p>
                <p className="text-xs text-muted">
                  Found by{' '}
                  {runs.map((r, i) => (
                    <Fragment key={r.id}>
                      {i > 0 && ', '}
                      <Link to={runPath({ id: r.id, project_id: projectId, module: r.module })} className="text-accent hover:underline">
                        {r.name}
                      </Link>
                    </Fragment>
                  ))}
                </p>
              </div>
              <section className="flex flex-col gap-4">
                <h3 className="text-xs font-medium text-muted uppercase">Evidence{data ? ` (${data.items.length})` : ''}</h3>
                {isLoading && <Loading />}
                {error ? <ErrorBox error={error} /> : null}
                {data?.items.length === 0 && <p className="text-[13px] text-muted">No single reply is attached: the suggestion rests on the run as a whole. Open the run to see its summary.</p>}
                {data?.items.map((item, n) => (
                  <EvidenceItem
                    key={item.result_id ?? n}
                    item={item}
                    n={n}
                    brief={runs.length === 1}
                    action={
                      item.run_id &&
                      item.result_id != null && (
                        <Button size="xs" variant="ghost" icon={<ExternalLink className="size-3.5" />} aria-label={`Open result #${item.seq}`} title="The whole exchange, with Hit and Not a Hit" onClick={() => openResult(data, item.run_id ?? '', item.result_id ?? 0)}>
                          Open Result
                        </Button>
                      )
                    }
                  />
                ))}
              </section>
              {data && (
                <section className="rounded-lg border border-line">
                  <button type="button" aria-expanded={how} onClick={() => setHow(!how)} className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-muted uppercase hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
                    {how ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                    How It Was Found
                    <span className="ml-auto font-normal normal-case">Method, detection, settings, reproduction</span>
                  </button>
                  {how && (
                    <div className="border-t border-line px-3 py-3">
                      <ProvenanceView p={{ ...data, items: [] }} />
                    </div>
                  )}
                </section>
              )}
              {group.draft.recommendation && (
                <section>
                  <h3 className="mb-1 text-xs font-medium text-muted uppercase">Recommendation</h3>
                  <p className="text-[13px] whitespace-pre-wrap">{group.draft.recommendation}</p>
                </section>
              )}
            </div>
            {/* On the left: a toast covers the right corner. */}
            <div className="sticky bottom-0 flex flex-wrap items-center gap-2 border-t border-line bg-surface px-5 py-3">
              {group.finding && (
                <Button variant="primary" onClick={() => void attach(group).then((done) => done && next())}>
                  Add to Finding
                </Button>
              )}
              <Button variant={group.finding ? 'secondary' : 'primary'} icon={<ShieldPlus className="size-4" />} onClick={() => setDraft(suggestionDraft(projectId, group, meta?.atlas))}>
                {group.finding ? 'New Finding' : 'Add Finding'}
              </Button>
              <Button variant="ghost" title="Not worth a finding: stop listing it, also after a re-run" onClick={() => void dismiss(group).then((done) => done && next())}>
                Dismiss
              </Button>
              <span className="ml-auto text-xs text-muted">{group.finding ? `“${group.finding.title}” already records this weakness.` : `${plural(runs.length, 'run')} found it`}</span>
            </div>
          </div>
        )}
      </Drawer>
      {result && <ResultDrawer runId={result.runId} rows={result.rows} index={result.index} onIndexChange={(i) => setResult(i === null ? null : { ...result, index: i })} />}
      <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} onSaved={next} />
    </>
  )
}
