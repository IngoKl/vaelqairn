/** A run's findings: what its module suggests, and what was already recorded from it. */
import { Check, SearchCheck, ShieldAlert, ShieldPlus } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { useFindings, useMeta, useSuggestions } from '../api/hooks'
import type { FindingIn, FindingSuggestion, Run } from '../api/types'
import { findingPath, projectPath } from '../lib/paths'
import { severityLabel } from '../lib/severity'
import { groupOf, groupRuns } from '../lib/suggestions'
import { cn } from '../lib/utils'
import { AtlasBadges, categoryLabel, defaultAtlas, FindingDialog, FindingStatusBadge, OwaspBadge, owaspTitle, SeverityBadge, suggestionDraft, useSuggestionActions } from './findings'
import { SuggestionReview } from './reviewSuggestion'
import { Badge, Button, Card } from './ui'

/** Suggested findings from the run's summary plus the findings already recorded for the run. */
export function FindingsPanel({ run }: { run: Run }) {
  const suggestions = (run.summary?.findings ?? []) as FindingSuggestion[]
  const { data: findings = [] } = useFindings({ run_id: run.id })
  const projectId = run.project_id ?? ''
  const groups = useSuggestions(projectId)
  const { data: meta } = useMeta()
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)
  const [reviewing, setReviewing] = useState<string | null>(null)
  const { dismiss, restore, attach } = useSuggestionActions(projectId)
  const tagged = new Set(run.summary?.manual?.tagged ?? [])
  // A suggestion already added as one of this run's findings is listed once, as that finding (below).
  // One added as another run's finding keeps its row, marked Added.
  const recorded = new Set(findings.flatMap((f) => f.source.split('\n')))
  const open = suggestions.filter((s) => !recorded.has(s.key))
  const waiting = (groups ?? []).filter((g) => g.state === 'pending' && g.members.some((m) => m.run_id === run.id))
  if (!suggestions.length && !findings.length) return null
  return (
    <Card
      title="Findings"
      subtitle={suggestions.length ? "Suggested by this module: review the evidence, add the ones that hold up to the project's findings and dismiss the rest" : undefined}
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
        const group = groups && groupOf(groups, run.id, s.key)
        const added = !!groups && !group
        const isDismissed = group?.state === 'dismissed'
        const others = group ? groupRuns(group).length - 1 : 0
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
              {!isDismissed && group?.dismissed_as && <p className="mt-1 text-xs text-warn">Dismissed earlier as {severityLabel(group.dismissed_as)}.</p>}
              {others > 0 && !isDismissed && (
                <p className="mt-1 text-xs text-muted">
                  Also found by {others} other run{others === 1 ? '' : 's'}: one finding takes the evidence of all of them.
                </p>
              )}
            </div>
            {!groups ? null : added ? (
              <span className="ml-auto flex shrink-0 items-center gap-1 text-xs text-ok">
                <Check className="size-3.5" /> Added
              </span>
            ) : isDismissed ? (
              <span className="ml-auto flex shrink-0 items-center gap-2 text-xs text-muted">
                Dismissed
                <Button size="xs" variant="ghost" onClick={() => void restore(group, [s.key])}>
                  Restore
                </Button>
              </span>
            ) : (
              <span className="ml-auto flex shrink-0 items-center gap-1.5">
                <Button size="sm" variant="ghost" title="Not worth a finding: stop listing it, also after a re-run" onClick={() => group && void dismiss(group, [s.key])}>
                  Dismiss
                </Button>
                {group?.finding ? (
                  <Button size="sm" title={`Add this evidence to the finding “${group.finding.title}”`} onClick={() => void attach(group)}>
                    Add to Finding
                  </Button>
                ) : (
                  <Button size="sm" icon={<ShieldPlus className="size-3.5" />} onClick={() => group && setDraft(suggestionDraft(projectId, group, meta?.atlas))}>
                    Add Finding
                  </Button>
                )}
                <Button size="sm" variant="primary" icon={<SearchCheck className="size-3.5" />} title="Look at the evidence, then decide" onClick={() => group && setReviewing(group.id)}>
                  Review
                </Button>
              </span>
            )}
          </div>
        )
      })}
      {findings.map((f) => (
        <Link key={f.id} to={findingPath(f)} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 hover:bg-surface-2">
          <ShieldAlert className="size-4 shrink-0 text-muted" />
          <span className="min-w-0 flex-1 basis-48 truncate text-[13px]">{f.title}</span>
          <SeverityBadge severity={f.severity} />
          <span className="text-xs text-muted" title={owaspTitle(meta, f.category)}>{categoryLabel(meta?.owasp, f.category)}</span>
          <FindingStatusBadge status={f.status} />
        </Link>
      ))}
      <SuggestionReview projectId={projectId} groups={waiting} openId={reviewing} onOpen={setReviewing} />
      <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} />
    </Card>
  )
}
