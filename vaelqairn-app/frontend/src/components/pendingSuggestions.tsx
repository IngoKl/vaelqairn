import { ShieldPlus, ShieldQuestion } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { useMeta, usePendingSuggestions } from '../api/hooks'
import type { FindingIn } from '../api/types'
import { runDetailPath } from '../lib/paths'
import { cn, isolate } from '../lib/utils'
import { FindingDialog, SeverityBadge, suggestionDraft, useDismissSuggestion } from './findings'
import { Button, Card } from './ui'

/** Runs listed before "Show All". */
const SHOWN = 5

/**
 * The project's suggested findings that nobody has added or dismissed yet, grouped by run. Each can be
 * added (the finding dialog opens prefilled, as on the run's Summary) or dismissed right here; the run
 * name links to its Summary for the evidence. Renders nothing while loading or when every suggestion is
 * handled.
 */
export function PendingSuggestions({ projectId, className }: { projectId: string; className?: string }) {
  const pending = usePendingSuggestions(projectId) ?? []
  const { data: meta } = useMeta()
  const { dismiss } = useDismissSuggestion()
  const [all, setAll] = useState(false)
  const [draft, setDraft] = useState<Partial<FindingIn> | null>(null)
  if (!pending.length && !draft) return null
  const total = pending.reduce((n, p) => n + p.suggestions.length, 0)
  const shown = all ? pending : pending.slice(0, SHOWN)
  return (
    <>
      {pending.length > 0 && (
        <Card
          className={cn('border-warn/30', className)}
          title={
            <span className="flex items-center gap-1.5">
              <ShieldQuestion className="size-4 text-warn" />
              {total} Suggested Finding{total === 1 ? '' : 's'} to Review
            </span>
          }
          subtitle="Suggested by your runs and not added yet. Add the ones that hold up (check the evidence on the run's Summary first) and dismiss the rest."
          bodyClassName="flex flex-col divide-y divide-line p-0"
        >
          {shown.map(({ run, suggestions }) => (
            <div key={run.id} className="flex flex-col py-1.5">
              <Link to={runDetailPath(run)} className="truncate px-4 py-1 text-xs font-medium text-muted hover:text-accent focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent">
                {run.name}
              </Link>
              {suggestions.map((s) => (
                <div key={s.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-1.5">
                  <SeverityBadge severity={s.severity} />
                  <span className="min-w-0 flex-1 truncate text-[13px]" title={s.description || s.title}>
                    {s.title}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <Button size="xs" variant="ghost" title="Not worth a finding: stop listing it as waiting for review" aria-label={`Dismiss “${isolate(s.title)}”`} onClick={() => void dismiss(run, s)}>
                      Dismiss
                    </Button>
                    <Button size="xs" icon={<ShieldPlus className="size-3.5" />} aria-label={`Add Finding “${isolate(s.title)}”`} onClick={() => setDraft(suggestionDraft(run, s, meta?.atlas))}>
                      Add Finding
                    </Button>
                  </span>
                </div>
              ))}
            </div>
          ))}
          {pending.length > SHOWN && (
            <div className="px-4 py-2">
              <Button size="xs" variant="ghost" onClick={() => setAll(!all)}>
                {all ? 'Show Fewer' : `Show All ${pending.length} Runs`}
              </Button>
            </div>
          )}
        </Card>
      )}
      <FindingDialog open={!!draft} onOpenChange={(v) => !v && setDraft(null)} initial={draft ?? undefined} />
    </>
  )
}
