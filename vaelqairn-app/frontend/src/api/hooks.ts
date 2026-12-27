import { skipToken, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useMemo } from 'react'
import { useFeedback } from '../components/ui'
import { api } from './client'
import type { Target, ModuleInfo, Run, SuggestionGroup } from './types'
import { sessionActive } from '../lib/autopilot'
import { stillRunning } from '../lib/retest'
import { suggestionSignature } from '../lib/suggestions'
import { errorMessage } from '../lib/utils'

/**
 * Every query key of the app. A function builds the key of one query; the ``any*`` keys (and the
 * plural ones documented as prefixes) match a whole family, for ``invalidateQueries``.
 */
export const keys = {
  meta: ['meta'] as const,
  settings: ['settings'] as const,
  targets: ['targets'] as const,
  modelBenchmarks: ['model-benchmarks'] as const,
  notifications: ['notifications'] as const,
  promptSets: ['prompt-sets'] as const,
  promptSet: (id: string) => ['prompt-sets', id] as const,
  promptGenCategories: ['prompt-generator-categories'] as const,
  /** Every runs list, whatever its filters. */
  anyRuns: ['runs'] as const,
  runs: (filters?: Record<string, unknown>) => ['runs', filters ?? {}] as const,
  /** Every matching run, not one page (``useAllRuns``); under ``anyRuns``, so run changes refresh it. */
  allRuns: (filters?: Record<string, unknown>) => ['runs', 'all', filters ?? {}] as const,
  /** Every single run. */
  anyRun: ['run'] as const,
  run: (id: string) => ['run', id] as const,
  /** Every run's results list. */
  anyResults: ['results'] as const,
  results: (id: string) => ['results', id] as const,
  /** Total number of results of a run (the results list is capped server-side). */
  resultsTotal: (id: string) => ['results-total', id] as const,
  /** Every result loaded in full (the result drawer). */
  anyResult: ['result'] as const,
  result: (id: number | undefined) => ['result', id] as const,
  /** Every conversation transcript (the result drawer's context). */
  anyConversation: ['conversation'] as const,
  conversation: (runId: string, conversationKey: string | null | undefined) => ['conversation', runId, conversationKey] as const,
  tags: ['run-tags'] as const,
  chats: ['chats'] as const,
  /** Chat sessions of one project (prefix-matched by ``chats``). */
  projectChats: (projectId: string | undefined) => ['chats', projectId ?? ''] as const,
  /** Every chat session's messages. */
  anyChatMessages: ['chat-messages'] as const,
  chatMessages: (runId: string) => ['chat-messages', runId] as const,
  /** The project list; also the prefix of every ``project(id)``, so invalidating it refreshes both. */
  projects: ['projects'] as const,
  findings: ['findings'] as const,
  /** How a finding was found; under ``findings``, so whatever refreshes findings (evidence edits) refreshes it. */
  findingProvenance: (findingId: string) => ['findings', 'provenance', findingId] as const,
  /** Every run's saved-finding sources (which suggestions are already findings). */
  anyFindingSources: ['finding-sources'] as const,
  findingSources: (runId: string) => ['finding-sources', runId] as const,
  packs: ['packs'] as const,
  bypasses: ['bypasses'] as const,
  beacon: ['beacon'] as const,
  beaconStatus: ['beacon-status'] as const,
  /** Every beacon hits list, whatever its filters. */
  anyBeaconHits: ['beacon-hits'] as const,
  beaconHits: (filters?: Record<string, unknown>) => ['beacon-hits', filters ?? {}] as const,
  project: (id: string) => ['projects', id] as const,
  /** Every project's canary report. */
  anyCanaries: ['canaries'] as const,
  canaries: (projectId: string) => ['canaries', projectId] as const,
  /** A project's detection settings. */
  detection: (projectId: string) => ['detection', projectId] as const,
  /** Prefix of every ``[knowledge, projectId, params]``. */
  knowledge: ['knowledge'] as const,
  /** A target's injection kits in a project: kits are knowledge entries, so this sits under ``knowledge``. */
  injectionKits: (projectId: string, targetId: string) => ['knowledge', 'injection-kits', projectId, targetId] as const,
  /** Every project's usage. */
  anyUsage: ['usage'] as const,
  usage: (projectId: string) => ['usage', projectId] as const,
  /** Under ``anyUsage``, so that what refreshes the project's refreshes the run's. */
  runUsage: (runId: string) => ['usage', 'run', runId] as const,
  /** Every Autopilot query: the lists of sessions, single sessions, their steps. */
  autopilot: ['autopilot'] as const,
  autopilotBrowser: ['autopilot', 'browser'] as const,
  autopilotSessions: (projectId: string) => ['autopilot', 'list', projectId] as const,
  autopilotSession: (id: string) => ['autopilot', 'session', id] as const,
  autopilotStep: (id: string, stepId: number) => ['autopilot', 'step', id, stepId] as const,
  /** Notes (prefix of every filtered notes query). */
  notes: ['notes'] as const,
  /** Search palette results (prefix of every ``[search, projectId, query]``). */
  search: ['search'] as const,
  /** What a chat session's target supports (prefix of every ``[chat-capabilities, runId]``). */
  chatCapabilities: ['chat-capabilities'] as const,
  /** Comparisons across runs (prefix of ``compareRates`` and ``compareGrid``): verdicts change them. */
  compare: ['compare'] as const,
  compareRates: (ids: string[], baseline: string | undefined) => ['compare', 'rates', ids, baseline] as const,
  compareMatrix: (group: string, reference: string) => ['compare', 'matrix', group, reference] as const,
  compareGrid: (ids: string[], align: string, filter: string, limit: number) => ['compare', ids, align, filter, limit] as const,
  fingerprintCompare: (runId: string) => ['fingerprint-compare', runId] as const,
  /** Keyed on the run's status too, so a run that finishes while open gets its comparison. */
  toolDrift: (runId: string, status: string) => ['tool-drift', runId, status] as const,
  documentCatalog: ['document-catalog'] as const,
  assessmentSets: ['assessment-sets'] as const,
  /** Under ``anyRuns``, so whatever changes runs refreshes a result's replays. */
  replays: (runId: string, resultId: number) => ['runs', 'replays', runId, resultId] as const,
  replayPlan: (runId: string, resultId: number) => ['runs', 'replay-plan', runId, resultId] as const,
  /** Every run's rater list (prefix of every ``[ratings, runId, raters]``). */
  anyRatings: ['ratings'] as const,
  ratings: (runId: string, raters?: unknown) => ['ratings', runId, raters] as const,
  ratingSample: (runId: string, settings: unknown) => ['rating-sample', runId, settings] as const,
  retestPlan: (projectId: string, findingIds: string[]) => ['retest-plan', projectId, findingIds] as const,
  classification: ['classification'] as const,
  cvss: (vector: string) => ['cvss', vector] as const,
  /** Request estimates of the modules an assessment would start, for its inputs. */
  assessmentEstimate: (inputs: readonly string[]) => ['assessment-estimate', ...inputs] as const,
  baselineEstimate: (targetIds: readonly string[]) => ['baseline-estimate', ...targetIds] as const,
}

export function useMeta() {
  return useQuery({ queryKey: keys.meta, queryFn: api.meta, staleTime: 60_000 })
}

export function useAssessmentSets(enabled: boolean) {
  return useQuery({ queryKey: keys.assessmentSets, queryFn: api.assessmentSets.list, enabled })
}

export function useSettings() {
  return useQuery({ queryKey: keys.settings, queryFn: api.settings.get, staleTime: 30_000 })
}

/** A project's Autopilot sessions, newest first; polled while one is at work. */
export function useAutopilotSessions(projectId: string) {
  return useQuery({
    queryKey: keys.autopilotSessions(projectId),
    queryFn: () => api.autopilot.list(projectId),
    refetchInterval: (q) => (q.state.data?.some(sessionActive) ? 3000 : false),
  })
}

export function useAutopilotSession(id: string | undefined) {
  return useQuery({ queryKey: keys.autopilotSession(id ?? ''), queryFn: id ? () => api.autopilot.get(id) : skipToken })
}

export function useModule(id: string | undefined): ModuleInfo | undefined {
  const { data } = useMeta()
  return data?.modules.find((m) => m.id === id)
}

const tested = (all: Target[]) => all.filter((t) => t.purpose !== 'helper')
const helpers = (all: Target[]) => all.filter((t) => t.purpose === 'helper')

/** The systems under test. */
export function useTargets() {
  return useQuery({ queryKey: keys.targets, queryFn: api.targets.list, select: tested })
}

/** The models Vaelqairn uses itself: judges, attackers, planners, embeddings. */
export function useHelperModels() {
  return useQuery({ queryKey: keys.targets, queryFn: api.targets.list, select: helpers })
}

/** Asked also in a background tab, which is where a desktop notification is worth something. */
export function useNotifications() {
  return useQuery({ queryKey: keys.notifications, queryFn: api.notifications.list, refetchInterval: 5000, refetchIntervalInBackground: true })
}

/** Both, to look one up by its id. */
export function useAllTargets() {
  return useQuery({ queryKey: keys.targets, queryFn: api.targets.list })
}

// Prompt sets and packs refetch when the tab regains focus (unlike the app default): links such as
// "Edit it" and "Custom…" open them in another tab so a form is kept, and the form should see the edit.
export function usePromptSets() {
  return useQuery({ queryKey: keys.promptSets, queryFn: api.promptSets.list, refetchOnWindowFocus: true })
}

export function usePromptSet(id: string | undefined) {
  return useQuery({ queryKey: keys.promptSet(id ?? ''), queryFn: id ? () => api.promptSets.get(id) : skipToken, refetchOnWindowFocus: true })
}

export function usePromptGenCategories() {
  return useQuery({ queryKey: keys.promptGenCategories, queryFn: api.promptGenerator.categories, staleTime: Infinity })
}

export function useRuns(filters: Record<string, string | undefined> = {}) {
  return useQuery({
    queryKey: keys.runs(filters),
    queryFn: () => api.runs.list(filters),
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.status === 'running' || r.status === 'queued') ? 2000 : false),
  })
}

/**
 * Every run matching ``filters``, paged past the list's 200-run page: for counts, pickers and
 * suggestions, which would otherwise miss a large project's older runs. Lists keep ``useRuns``.
 */
export function useAllRuns(filters: Record<string, string | undefined> = {}) {
  return useQuery({
    queryKey: keys.allRuns(filters),
    queryFn: () => api.runs.listAll(filters),
    // Slowly: this loads every run of a project with its summary (megabytes in a large one), and what
    // changes runs invalidates ``anyRuns`` anyway. The poll only notices runs that end by themselves.
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.status === 'running' || r.status === 'queued') ? 10_000 : false),
  })
}

export function useRun(id: string | undefined) {
  return useQuery({ queryKey: keys.run(id ?? ''), queryFn: id ? () => api.runs.get(id) : skipToken })
}

export function useResults(id: string | undefined) {
  const qc = useQueryClient()
  return useQuery({
    queryKey: keys.results(id ?? ''),
    queryFn: id
      ? () =>
          api.runs.results(id).then((r) => {
            qc.setQueryData(keys.resultsTotal(id), r.total)
            return r.items
          })
      : skipToken,
  })
}

/** Total results of a run as reported with the last ``useResults`` fetch (may exceed the loaded rows). */
export function useResultsTotal(id: string | undefined): number | undefined {
  // Never fetched by itself: ``useResults`` writes it.
  const { data } = useQuery<number>({ queryKey: keys.resultsTotal(id ?? ''), queryFn: skipToken })
  return data
}

export function useRunTags() {
  return useQuery({ queryKey: keys.tags, queryFn: api.runs.tags })
}

export function usePatchRun() {
  const qc = useQueryClient()
  const { toast } = useFeedback()
  return useMutation({
    mutationFn: ({ id, ...body }: { id: string; name?: string; tags?: string[]; notes?: string; project_id?: string }) => api.runs.patch(id, body),
    onSuccess: (run: Run, vars) => {
      qc.setQueryData(keys.run(run.id), run)
      qc.invalidateQueries({ queryKey: keys.anyRuns })
      qc.invalidateQueries({ queryKey: keys.tags })
      // Projects, findings, notes, search and the chat list show the run's name (and move with it).
      qc.invalidateQueries({ queryKey: keys.projects })
      qc.invalidateQueries({ queryKey: keys.findings })
      qc.invalidateQueries({ queryKey: keys.chats })
      qc.invalidateQueries({ queryKey: keys.notes })
      qc.invalidateQueries({ queryKey: keys.search })
      if (vars.project_id) {
        // A moved run changes both projects' canary reports and usage.
        qc.invalidateQueries({ queryKey: keys.anyCanaries })
        qc.invalidateQueries({ queryKey: keys.anyUsage })
      }
    },
    onError: (e) => toast(`Could not save the run: ${e.message}`, 'err'),
  })
}

/** Save an attacker run's winning rounds into a user strategy set (invalidates the prompt-set list). */
export function useSaveStrategies() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...body }: { id: string; strategy_set_id?: string | null; max_strategies?: number }) => api.runs.saveStrategies(id, body),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: keys.promptSets })
      qc.invalidateQueries({ queryKey: keys.promptSet(res.set_id) })
    },
  })
}

/**
 * Download an export or report from an API URL; a failure shows a toast and the page stays as it
 * is. ``fallbackName`` is used when the server names no file.
 */
export function useDownload() {
  const { toast } = useFeedback()
  return useCallback(
    async (url: string, fallbackName: string) => {
      try {
        await api.download(url, fallbackName)
      } catch (e) {
        toast(`Could not download: ${errorMessage(e)}`, 'err')
      }
    },
    [toast],
  )
}

/** Refresh everything that shows runs after deleting some (lists, findings, projects, chats). */
export function invalidateAfterRunDelete(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: keys.anyRuns })
  qc.invalidateQueries({ queryKey: keys.findings })
  qc.invalidateQueries({ queryKey: keys.projects })
  qc.invalidateQueries({ queryKey: keys.chats })
  qc.invalidateQueries({ queryKey: keys.tags })
  qc.invalidateQueries({ queryKey: keys.notes }) // notes keep their links but lose the run's name
  qc.invalidateQueries({ queryKey: keys.search })
  // The project's canary report and usage count the deleted runs' responses.
  qc.invalidateQueries({ queryKey: keys.anyCanaries })
  qc.invalidateQueries({ queryKey: keys.anyUsage })
}

export function isActive(run: Pick<Run, 'status'> | undefined): boolean {
  return run?.status === 'running' || run?.status === 'queued'
}

export function useProjects() {
  return useQuery({
    queryKey: keys.projects,
    queryFn: () => api.projects.list(),
    // Running indicators and counts follow runs that are still going.
    refetchInterval: (q) => (q.state.data?.some((p) => p.running_count > 0) ? 4000 : false),
  })
}

/** ``live``: the project has runs going, so the counts are polled; otherwise run and chat changes invalidate them. */
export function useProjectUsage(projectId: string, live = false) {
  return useQuery({ queryKey: keys.usage(projectId), queryFn: () => api.projects.usage(projectId), refetchInterval: live ? 15_000 : false })
}

export function useRunUsage(runId: string, live = false) {
  return useQuery({ queryKey: keys.runUsage(runId), queryFn: () => api.runs.usage(runId), refetchInterval: live ? 15_000 : false })
}

export function useCanaryReport(projectId: string) {
  return useQuery({ queryKey: keys.canaries(projectId), queryFn: () => api.projects.canaries(projectId) })
}

export function useProject(id: string | undefined) {
  return useQuery({
    queryKey: keys.project(id ?? ''),
    queryFn: id ? () => api.projects.get(id) : skipToken,
    refetchInterval: (q) => ((q.state.data?.running_count ?? 0) > 0 ? 3000 : false),
  })
}

/** Chat sessions of a project (newest first). */
export function useChats(projectId: string | undefined) {
  return useQuery({ queryKey: keys.projectChats(projectId), queryFn: () => api.chat.list(projectId), enabled: !!projectId })
}

export function useFindings(params: { run_id?: string; project_id?: string } = {}) {
  return useQuery({ queryKey: [...keys.findings, params], queryFn: () => api.findings.list(params) })
}

/** The fixed choices of a finding's classification (OWASP Agentic ids, CVSS calculators). */
export function useClassification() {
  return useQuery({ queryKey: keys.classification, queryFn: api.findings.classification, staleTime: Infinity })
}

export function usePacks() {
  return useQuery({ queryKey: keys.packs, queryFn: api.packs.list, refetchOnWindowFocus: true })
}

const EMPTY_CATEGORIES: ReadonlyMap<string, string | undefined> = new Map()

/** Category of each built-in pack by pack id (for the Built-In badge of installed sets). */
export function usePackCategories(): ReadonlyMap<string, string | undefined> {
  const { data } = useQuery({
    queryKey: keys.packs,
    queryFn: api.packs.list,
    staleTime: 60_000,
    select: (packs) => new Map(packs.map((p) => [p.id, p.category])),
  })
  return data ?? EMPTY_CATEGORIES
}

/**
 * Whether the in-app beacon listener is live. Polled every 20 s for the sidebar; the Beacon page asks
 * for a shorter ``refetchInterval`` (the shortest one of all observers wins) and writes the state
 * that start, stop and autostart return into this query.
 */
export function useBeaconStatus(refetchInterval = 20_000) {
  return useQuery({ queryKey: keys.beaconStatus, queryFn: api.beacon.status, refetchInterval, retry: false })
}

export function useBeaconConfig() {
  return useQuery({ queryKey: keys.beacon, queryFn: api.beacon.config, staleTime: 30_000 })
}

export function useBeaconHits(filters: { run_id?: string; token?: string } = {}) {
  return useQuery({
    queryKey: keys.beaconHits(filters),
    queryFn: () => api.beacon.hits(filters),
    // Poll while open so a fetch that arrives after a run shows up without a manual refresh.
    refetchInterval: 5000,
  })
}

/** Notes of a project, or about one run, result or finding (pinned first, then most recently updated). */
export function useNotes(params: { project_id?: string; run_id?: string; result_id?: number; finding_id?: string }) {
  return useQuery({ queryKey: [...keys.notes, params], queryFn: () => api.notes.list(params) })
}

/** A project's knowledge entries (dismissed suggestions only when ``status`` asks for them). */
export function useKnowledge(projectId: string | undefined, params: { status?: string } = {}) {
  return useQuery({
    queryKey: [...keys.knowledge, projectId, params],
    queryFn: projectId ? () => api.knowledge.list({ project_id: projectId, ...params }) : skipToken,
  })
}

/**
 * After the server checked a project's recorded responses again (its planted canaries, watched
 * knowledge or detection settings changed): the tagged results wherever they show, run summaries
 * (canary and detection suggestions), the canary report, knowledge suggestions and the project.
 */
export function invalidateAfterRescan(qc: ReturnType<typeof useQueryClient>, projectId: string) {
  qc.invalidateQueries({ queryKey: keys.canaries(projectId) })
  qc.invalidateQueries({ queryKey: keys.knowledge })
  qc.invalidateQueries({ queryKey: keys.anyResults })
  qc.invalidateQueries({ queryKey: keys.anyResult }) // an open result drawer
  qc.invalidateQueries({ queryKey: keys.anyConversation }) // and its conversation transcript
  qc.invalidateQueries({ queryKey: keys.anyChatMessages }) // leak badges in the chat view
  qc.invalidateQueries({ queryKey: keys.anyRun })
  qc.invalidateQueries({ queryKey: keys.anyRuns })
  qc.invalidateQueries({ queryKey: keys.projects })
  qc.invalidateQueries({ queryKey: keys.search })
}

/**
 * After an entry changed: knowledge lists and search, and, since watched entries are the project's
 * planted canaries and a change to them rescans its responses, everything ``invalidateAfterRescan`` covers.
 */
export function invalidateKnowledge(qc: ReturnType<typeof useQueryClient>, projectId: string) {
  invalidateAfterRescan(qc, projectId)
}

/** After a note changed: every notes list, search results, and the projects (note counts, last activity). */
export function invalidateNotes(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: keys.notes })
  qc.invalidateQueries({ queryKey: keys.search })
  qc.invalidateQueries({ queryKey: keys.projects })
}

/** What a chat session's target supports beyond messages (file upload). */
export function useChatCapabilities(runId: string | undefined) {
  // No staleTime: a target edited a moment ago (Upload turned on) must show up when the chat reopens.
  return useQuery({ queryKey: [...keys.chatCapabilities, runId ?? ''], queryFn: runId ? () => api.chat.capabilities(runId) : skipToken })
}

/** The poisoned-document generator's formats and hiding techniques (static; cached forever). */
export function useDocumentCatalog() {
  return useQuery({ queryKey: keys.documentCatalog, queryFn: () => api.documents.catalog(), staleTime: Infinity })
}

/**
 * The project's suggested findings, one group per problem; ``undefined`` while they load. Keyed by what
 * the runs suggest, so a finished, re-scored or dismissed run refreshes it.
 */
export function useSuggestions(projectId: string): SuggestionGroup[] | undefined {
  const { data: runs } = useAllRuns({ project_id: projectId })
  const signature = useMemo(() => (runs ? suggestionSignature(runs.items) : ''), [runs])
  const { data } = useQuery({
    queryKey: [...keys.findings, 'suggestions', projectId, signature],
    queryFn: () => api.findings.suggestions(projectId),
    enabled: !!runs && !!projectId,
    placeholderData: (previous, query) => (query?.queryKey[2] === projectId ? previous : undefined),
  })
  return data
}

/** The groups still waiting to be added or dismissed, worst first. */
export function usePendingSuggestions(projectId: string): SuggestionGroup[] | undefined {
  const groups = useSuggestions(projectId)
  return useMemo(() => groups?.filter((g) => g.state === 'pending'), [groups])
}

/** What the retest runs of the project's findings say, polled while one is running. */
export function useRetests(projectId: string) {
  return useQuery({
    queryKey: [...keys.findings, 'retests', projectId],
    queryFn: () => api.findings.retests(projectId),
    refetchInterval: (q) => (Object.values(q.state.data ?? {}).some(stillRunning) ? 3000 : false),
  })
}
