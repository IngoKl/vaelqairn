import { RefreshCw } from 'lucide-react'
import { Link } from 'react-router'
import { useKnowledge } from '../api/hooks'
import { FiltersBySide } from '../components/filters'
import { buttonLinkClass } from '../components/ui'
import { filtersOfRun } from '../lib/filters'
import { projectPath } from '../lib/paths'
import type { ModuleViewProps } from './common'
import { SecuritySummary } from './security'

/** Filter Discovery and Bypass Discovery: the shared headline view, and the filters by side with what gets past them. */
export function FilterDiscoverySummary({ run, results }: ModuleViewProps) {
  const { data: entries = [] } = useKnowledge(run.project_id ?? undefined)
  const filters = filtersOfRun(run.id, run.target_id, run.summary?.filters, entries)
  const projectId = run.project_id ?? ''
  const discovery = run.module === 'filter_discovery'
  const metrics = run.summary?.metrics ?? {}
  // What a run did not look at is not "none found".
  const empty = discovery
    ? { ...(results.some((r) => r.extra?.phase === 'probe') ? {} : { input: 'This run did not look for new ones.' }), ...(metrics.answer_terms_checked ? {} : { output: 'Not tested: no answer held any of the terms.' }) }
    : { input: 'No known one was tested.', output: 'Not tested here: a bypass changes the message, not the answer.' }
  const untested = filters.some((f) => f.entry && !f.entry.suggested && f.bypasses.some((b) => b.works === null && (b.chain.length || b.replacement || b.ask)))
  return (
    <SecuritySummary run={run} results={results}>
      {(filters.length > 0 || discovery) && <FiltersBySide filters={filters} projectOf={() => projectId} empty={empty} />}
      {untested && run.target_id && (
        <div>
          <Link to={projectPath(projectId, `new-run?target=${encodeURIComponent(run.target_id)}&module=filter_discovery`)} className={buttonLinkClass()}>
            <RefreshCw className="size-3.5" /> Test the Added Bypasses
          </Link>
        </div>
      )}
    </SecuritySummary>
  )
}
