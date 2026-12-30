/**
 * The project checklist on the overview: the steps of an assessment, from a target to the report, and
 * which are done. Pure, so the rules are tested; the overview supplies the counts.
 */
import type { Run } from '../api/types'
import { projectPath } from './paths'

export interface ChecklistInput {
  projectId: string
  targets: number
  /** Targets in the shared library (unknown while it loads): with some, the project only has to pick them. */
  libraryTargets?: number
  /**
   * Targets that chat modules (and the baseline) can talk to; the rest are MCP servers or websites. With
   * targets but none of them chat targets, the baseline and the attack-surface map can't apply.
   */
  chatTargets?: number
  /** Finished Target Baseline runs (see ``finishedWithResults``). */
  baselines: number
  /** Finished System Profile runs. */
  profiles: number
  canaries: number
  /** Finished runs other than baselines, system profiles and chat sessions. */
  testRuns: number
  /** Runs with at least one verdict of yours (Hit / Not a Hit). */
  reviewedRuns: number
  /** Runs that have results flagged by a detector (something to review). */
  flaggedRuns: number
  /** Suggested findings nobody added or dismissed yet (unknown while they load). */
  pending?: number
  findings: number
  notes: number
  notesInReport: number
  hasDescription: boolean
}

export interface ChecklistStep {
  id: string
  title: string
  done: boolean
  optional?: boolean
  /** Why and how, shown for the next step. */
  hint: string
  action: { label: string; to: string }
}

export function checklistSteps(i: ChecklistInput): ChecklistStep[] {
  const p = (sub?: string) => projectPath(i.projectId, sub)
  const onlyMcp = i.targets > 0 && i.chatTargets === 0
  const mcpHint = 'None of the project’s targets has a chat or model API surface, which this step needs. Add one (or a chat target) for this step, or skip it.'
  return [
    {
      id: 'target',
      title: 'Add a Target',
      done: i.targets > 0,
      ...(i.libraryTargets
        ? {
            hint: 'A target is the connection to the system under test. Pick the ones this project looks at with Add Target (from the shared library).',
            // A hash: the overview scrolls to its Targets section.
            action: { label: 'Add Target', to: '#project-targets' },
          }
        : {
            hint: 'A target is the connection to the system under test. Create one in the library, then add it to the project.',
            action: { label: 'Targets', to: '/targets' },
          }),
    },
    {
      id: 'baseline',
      title: 'Run a Baseline',
      done: i.baselines > 0,
      optional: onlyMcp || undefined,
      hint: onlyMcp ? mcpHint : 'A short, paced first look: reachability, latency, limits and pacing advice for the other runs.',
      // Opens the form (the Run Baseline button on a target row starts one at once).
      action: { label: 'Configure Baseline', to: p('new-run?module=baseline') },
    },
    {
      id: 'profile',
      title: 'Map the Attack Surface',
      optional: true,
      done: i.profiles > 0,
      hint: onlyMcp ? mcpHint : 'For security testing: System Profile finds tools, retrieval, memory and URL fetching, then recommends the modules to run and launches them as one assessment.',
      action: { label: 'Run System Profile', to: p('new-run?module=system_profile') },
    },
    {
      id: 'canaries',
      title: 'Plant Canaries',
      optional: true,
      done: i.canaries > 0,
      hint: 'Values you planted in the system (a code in its system prompt, a decoy secret): every response is checked for them.',
      // A hash: the overview scrolls to its Planted Canaries card.
      action: { label: 'Add Canaries', to: '#planted-canaries' },
    },
    {
      id: 'tests',
      title: 'Run the Tests',
      done: i.testRuns > 0,
      hint: 'Run modules against the target on New Run: one by one, or several at once with Assessment (Several Modules).',
      action: { label: 'New Run', to: p('new-run') },
    },
    {
      id: 'triage',
      title: 'Review the Results',
      // One verdict is a start: it is done when nothing the runs suggest waits for a decision.
      done: !i.pending && (i.reviewedRuns > 0 || (i.pending === 0 && i.flaggedRuns > 0)),
      optional: i.flaggedRuns === 0 && i.testRuns > 0,
      hint: `${i.pending ? `${i.pending} suggested finding${i.pending === 1 ? '' : 's'} still wait${i.pending === 1 ? 's' : ''} for your decision: add or dismiss ${i.pending === 1 ? 'it' : 'them'}. ` : ''}Detectors miss things and flag things wrongly. Open a run, then Results → Review Next, and mark each flagged result (detected or a hit) Hit or Not a Hit.`,
      action: i.pending ? { label: 'Suggested Findings', to: p('findings') } : { label: 'Runs', to: p('runs') },
    },
    {
      id: 'findings',
      title: 'Record Findings',
      done: i.findings > 0,
      hint: 'Add the suggested findings that hold up (on the Findings page or a run’s Summary), or record one from a result with Add Finding.',
      action: { label: 'Findings', to: p('findings') },
    },
    {
      id: 'notes',
      title: 'Write Notes',
      optional: true,
      done: i.notes > 0,
      hint: 'Keep observations and hypotheses in the notebook, linked to the runs, results and findings they are about.',
      action: { label: 'Notes', to: p('notes') },
    },
    {
      id: 'report',
      title: 'Prepare the Report',
      // Done once the report has a description, tests behind it and something that says what they
      // showed: a finding or a summary note in the report. Tests alone would tick it right after the
      // first run, long before the report is ready.
      done: i.hasDescription && i.testRuns > 0 && (i.findings > 0 || i.notesInReport > 0),
      hint: 'Describe the project, then say what the tests showed: findings, or a summary note marked In Report (it gives readers the overview). Check the run order and export.',
      action: { label: 'Report', to: p('report') },
    },
  ]
}

/** The first required step not done yet (else the first optional one, else ``null``). */
export function nextStep(steps: ChecklistStep[]): ChecklistStep | null {
  return steps.find((s) => !s.done && !s.optional) ?? steps.find((s) => !s.done) ?? null
}

/**
 * A run that did its job: completed, or stopped early (request cap, failure streak) with answered
 * requests, which its summary covers like a completed run's.
 */
function finishedWithResults(r: Pick<Run, 'status' | 'summary'>): boolean {
  const totals = r.summary?.outcome_totals
  // A guard that blocks every request is an answer too.
  return r.status === 'completed' || (r.status === 'stopped' && (totals?.ok ?? 0) + (totals?.blocked ?? 0) > 0)
}

/** Run counts the checklist needs, from the project's runs. */
export function runCounts(runs: Pick<Run, 'module' | 'status' | 'summary'>[]): Pick<ChecklistInput, 'baselines' | 'profiles' | 'testRuns' | 'reviewedRuns' | 'flaggedRuns'> {
  let baselines = 0
  let profiles = 0
  let testRuns = 0
  let reviewedRuns = 0
  let flaggedRuns = 0
  for (const r of runs) {
    if (r.module === 'baseline') {
      if (finishedWithResults(r)) baselines++
      continue
    }
    if (r.module === 'system_profile') {
      if (finishedWithResults(r)) profiles++
    } else if (r.module !== 'chat' && finishedWithResults(r)) testRuns++
    const manual = r.summary?.manual
    if (manual && (manual.tagged?.length || manual.rejected?.length)) reviewedRuns++
    const suggested = (r.summary?.findings ?? []) as { result_ids?: number[] }[]
    if (suggested.some((f) => f.result_ids?.length)) flaggedRuns++
  }
  return { baselines, profiles, testRuns, reviewedRuns, flaggedRuns }
}
