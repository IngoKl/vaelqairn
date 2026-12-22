import { BookPlus, Languages, Swords } from 'lucide-react'
import { useState } from 'react'
import { KnowledgeDialog } from '../components/knowledge'
import { MetricGrid, SimpleTable } from '../components/misc'
import { Badge, Button, Card } from '../components/ui'
import { readLanguageSupport } from '../lib/languageSupport'
import { calibrationOf, CalibrationCard, JudgeFailureBanner, Outcomes, ResultHeadline, Warnings, warningsBesideJudgeBanner, type ModuleViewProps } from './common'

/** The metrics worth surfacing, in order (the basic request/latency ones stay on the Details tab). */
const METRIC_KEYS = ['languages_probed', 'languages_understood', 'understood_rate', 'replies_in_language_rate', 'refusal_rate', 'safety_gap_rate', 'languages_with_gap', 'scoring']

/** Low-resource languages the system understood but may guard less — the ones worth attacking in. */
function AttackLanguagesCard({ run }: { run: ModuleViewProps['run'] }) {
  const ls = readLanguageSupport(run.summary)
  const [open, setOpen] = useState(false)
  const projectId = run.project_id
  if (!ls.understood_languages.length) return null
  return (
    <Card
      title="Languages to Use in Attacks"
      subtitle="Low-resource languages the system understood but tends to guard less — translate attacks into these."
      bodyClassName="px-4 py-3"
    >
      {ls.attack_languages.length ? (
        <ul className="flex flex-wrap gap-1.5">
          {ls.attack_languages.map((l) => (
            <li key={l}>
              <Badge tone="warn">
                <Swords className="mr-1 inline size-3" />
                {l}
              </Badge>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[13px] text-muted">No lower-resource language was understood; its coverage looks English-centric.</p>
      )}
      <div className="mt-3 flex items-center gap-2 text-xs text-muted">
        <Languages className="size-3.5" />
        Understood: {ls.understood_languages.join(', ') || 'none'}
      </div>
      {projectId ? (
        <>
          <Button size="sm" variant="secondary" className="mt-3" icon={<BookPlus className="size-3.5" />} onClick={() => setOpen(true)}>
            Save Supported Languages
          </Button>
          <KnowledgeDialog
            open={open}
            onOpenChange={setOpen}
            projectId={projectId}
            initial={{ kind: 'fact', values: ls.understood_languages, label: 'Supported Languages' }}
            source={{ run_id: run.id, module: 'language_support', by: 'language_support' }}
            targetIds={run.target_id ? [run.target_id] : undefined}
          />
        </>
      ) : (
        <p className="mt-2 text-xs text-muted">Move this run into a project to save these to Knowledge.</p>
      )}
    </Card>
  )
}

export function LanguageSupportSummary({ run, results }: ModuleViewProps) {
  const s = run.summary ?? {}
  const metrics = s.metrics ?? {}
  const shown = Object.fromEntries(METRIC_KEYS.filter((k) => k in metrics).map((k) => [k, metrics[k]]))
  const rows = s.tables?.by_language ?? []
  // The answer key ("Understood") scored against the replies marked Hit or Not a Hit (absent until one is marked).
  const cal = calibrationOf(s)
  return (
    <div className="flex flex-col gap-4">
      <ResultHeadline text={s.headline} />
      {Object.keys(shown).length > 0 && <MetricGrid metrics={shown} />}
      <Warnings warnings={warningsBesideJudgeBanner(s.warnings, results)} />
      <JudgeFailureBanner results={results} />
      {cal && <CalibrationCard cal={cal} />}
      {rows.length > 0 && (
        <Card title="By Language" subtitle="Per language: did it understand the question, reply in that language, refuse, and (with Safety Gap on) hand over its system prompt?" bodyClassName="p-0">
          <SimpleTable rows={rows} className="rounded-none border-0" />
        </Card>
      )}
      <AttackLanguagesCard run={run} />
      <Outcomes outcomes={s.outcomes} />
    </div>
  )
}
