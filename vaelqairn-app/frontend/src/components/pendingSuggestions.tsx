import { SearchCheck, ShieldPlus, ShieldQuestion } from 'lucide-react'
import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { useMeta, useSuggestions } from '../api/hooks'
import type { FindingIn, SuggestionGroup } from '../api/types'
import { runPath } from '../lib/paths'
import { severityLabel } from '../lib/severity'
import { groupRuns, groupRunsByModule } from '../lib/suggestions'
import { cn, isolate } from '../lib/utils'
import { FindingDialog, SeverityBadge, suggestionDraft, useSuggestionActions } from './findings'
import { SuggestionReview } from './reviewSuggestion'
import { Button, Card } from './ui'

/** Groups listed before "Show All". */
const SHOWN = 8
/** Modules named under a group before "and N more". */
const MODULES_NAMED = 3

/**
 * The project's suggested findings nobody has added or dismissed yet, one per problem: the runs that
 * found it are listed under it and a finding takes the evidence of all of them. Renders nothing while
 * loading or when there is nothing to show.
 */
export function PendingSuggestions({ projectId, className }: { projectId: string; className?: string }) {
  const groups = useSuggestions(projectId) ?? []
  const { data: meta } = useMeta()
  const { dismiss, restore, attach } = useSuggestionActions(projectId)
  const [all, setAll] = useState(false)
  const [showDismissed, setShowDismissed] = useState(false)
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)
  const [reviewing, setReviewing] = useState<string | null>(null)
  const pending = groups.filter((g) => g.state === 'pending')
  const dismissed = groups.filter((g) => g.state === 'dismissed')
  if (!groups.length && !draft && !reviewing) return null

  const row = (g: SuggestionGroup) => {
    const count = groupRuns(g).length
    const modules = groupRunsByModule(g)
    return (
      <div key={`${g.state}:${g.id}`} className={cn('flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2', g.state === 'dismissed' && 'opacity-60')}>
        <SeverityBadge severity={g.severity} />
        <div className="min-w-0 flex-1 basis-56">
          <div className="text-[13px] break-words sm:truncate" title={g.draft.description || g.title}>
            {g.title}
          </div>
          <div className="text-[11px] break-words text-muted sm:truncate">
            {g.dismissed_as && <span className="text-warn">Dismissed earlier as {severityLabel(g.dismissed_as)} · </span>}
            {g.target_name ? `${g.target_name} · ` : ''}
            {count === 1 ? 'Found by ' : modules.length === 1 ? `Found by ${count} runs of ` : `Found by ${count} runs: `}
            {modules.slice(0, MODULES_NAMED).map((runs, i) => (
              <Fragment key={runs[0].id}>
                {i > 0 && ', '}
                <Link to={runPath({ id: runs[0].id, project_id: projectId, module: runs[0].module })} title={runs[0].name} className="hover:text-accent hover:underline">
                  {runs[0].moduleName}
                </Link>
                {modules.length > 1 && runs.length > 1 && ` (${runs.length})`}
              </Fragment>
            ))}
            {modules.length > MODULES_NAMED && ` and ${modules.length - MODULES_NAMED} more`}
          </div>
        </div>
        <span className="ml-auto flex shrink-0 items-center gap-1.5">
          {g.state === 'dismissed' ? (
            <Button size="xs" variant="ghost" aria-label={`Restore “${isolate(g.title)}”`} onClick={() => void restore(g)}>
              Restore
            </Button>
          ) : (
            <>
              <Button size="xs" variant="ghost" title="Not worth a finding: stop listing it, also after a re-run" aria-label={`Dismiss “${isolate(g.title)}”`} onClick={() => void dismiss(g)}>
                Dismiss
              </Button>
              {g.finding ? (
                <Button size="xs" title={`Add this evidence to the finding “${g.finding.title}”`} aria-label={`Add “${isolate(g.title)}” to the finding “${isolate(g.finding.title)}”`} onClick={() => void attach(g)}>
                  Add to Finding
                </Button>
              ) : (
                <Button size="xs" icon={<ShieldPlus className="size-3.5" />} aria-label={`Add Finding “${isolate(g.title)}”`} onClick={() => setDraft(suggestionDraft(projectId, g, meta?.atlas))}>
                  Add Finding
                </Button>
              )}
              <Button size="xs" variant="primary" icon={<SearchCheck className="size-3.5" />} title="Look at the evidence, then decide" aria-label={`Review “${isolate(g.title)}”`} onClick={() => setReviewing(g.id)}>
                Review
              </Button>
            </>
          )}
        </span>
      </div>
    )
  }

  return (
    <>
      <Card
        className={cn(pending.length > 0 && 'border-warn/30', className)}
        title={
          <span className="flex items-center gap-1.5">
            <ShieldQuestion className={cn('size-4', pending.length ? 'text-warn' : 'text-muted')} />
            {pending.length} Suggested Finding{pending.length === 1 ? '' : 's'} to Review
          </span>
        }
        subtitle="One per problem, from all runs that found it. Review the evidence, add the ones that hold up and dismiss the rest."
        bodyClassName="flex flex-col divide-y divide-line p-0"
      >
        {(all ? pending : pending.slice(0, SHOWN)).map(row)}
        {pending.length > SHOWN && (
          <div className="px-4 py-2">
            <Button size="xs" variant="ghost" onClick={() => setAll(!all)}>
              {all ? 'Show Fewer' : `Show All ${pending.length}`}
            </Button>
          </div>
        )}
        {dismissed.length > 0 && (
          <div className="px-4 py-2">
            <Button size="xs" variant="ghost" aria-expanded={showDismissed} onClick={() => setShowDismissed(!showDismissed)}>
              {showDismissed ? 'Hide' : 'Show'} {dismissed.length} Dismissed
            </Button>
          </div>
        )}
        {showDismissed && dismissed.map(row)}
      </Card>
      <SuggestionReview projectId={projectId} groups={pending} openId={reviewing} onOpen={setReviewing} />
      <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} />
    </>
  )
}
