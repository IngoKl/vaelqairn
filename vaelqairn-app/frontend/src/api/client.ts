import type { TargetOutline } from '../lib/outline'
import { collectPages } from '../lib/paging'
import type { TargetProfile } from '../lib/targetMap'
import { createSSEParser, jsonEvents } from '../lib/sse'
import { decodeHeaderValue, downloadBlob, filenameFromDisposition, isAbortError } from '../lib/utils'
import type { AppModel, BenchmarkStatus, ConversationCheck, NotificationList, Purpose, AutopilotEvent, AutopilotIn, AutopilotSession, AutopilotSessionDetail, AutopilotStepDetail, AssessmentSetInfo, ResolvedAssessmentSet, Classification, ManualFields, Severity, AppSettings, GenProfile, BeaconConfig, BeaconHit, BeaconStatus, BypassSpec, Canary, CanaryReport, ChatEvent, ChatLearned, CompareFilter, CompareOut, DecodeResult, DetectionSettings, DismissedMatch, DocumentCatalog, Finding, FindingIn, GenerateDocIn, GenPromptItem, InjectionKit, KnowledgeEntry, KnowledgeIn, Meta, Provenance, Note, NoteIn, Pack, Project, ProjectDeleted, ProjectIn, ProjectUsage, PromptGenCategory, PromptGenEvent, PromptIn, PromptSet, PromptSetIn, RateCompareOut, ReplayPlan, ReplayRecord, Result, ResultList, Retest, RetestPlan, Run, RunCreate, RunEstimate, RunEvent, RunList, RunOptions, TargetMatrix, SaveStrategiesResult, SearchHit, SecondAccount, Stale, SuggestionGroup, Target, TargetExport, TargetIn, TargetUsage, TestResult } from './types'

export class ApiError extends Error {
  status: number
  detail: unknown
  constructor(status: number, detail: unknown) {
    super(formatDetail(detail) || `HTTP ${status}`)
    this.status = status
    this.detail = detail
  }
}

/** Where a FastAPI validation error's ``loc`` starts: the request part, not a field. */
const LOC_SOURCES: ReadonlySet<unknown> = new Set(['body', 'query', 'path', 'header', 'cookie'])

/**
 * An error ``detail`` as text; validation errors (``[{loc, msg}]``) become "field.path: message".
 * Only the leading request part is dropped, so a field named ``body`` keeps its place in the path.
 */
export function formatDetail(detail: unknown): string {
  if (!detail) return ''
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        if (d && typeof d === 'object' && 'msg' in d) {
          const raw = (d as { loc?: unknown }).loc
          const loc = Array.isArray(raw) ? (LOC_SOURCES.has(raw[0]) ? raw.slice(1) : raw).join('.') : ''
          return `${loc ? loc + ': ' : ''}${String((d as { msg: unknown }).msg)}`
        }
        return JSON.stringify(d)
      })
      .join('; ')
  }
  return JSON.stringify(detail)
}

/** The error of a failed response: FastAPI's ``detail`` when the body is JSON, else the text or status. */
async function errorFrom(res: Response): Promise<ApiError> {
  let text = ''
  try {
    text = await res.text()
  } catch {
    /* body unreadable */
  }
  let detail: unknown = text || res.statusText
  try {
    const data = JSON.parse(text) as unknown
    detail = (typeof data === 'object' && data !== null && 'detail' in data ? data.detail : undefined) ?? data
  } catch {
    /* not JSON */
  }
  return new ApiError(res.status, detail)
}

const JSON_HEADERS = { 'Content-Type': 'application/json' }

/** A POST with a JSON body, for the calls that read the response themselves. */
export const jsonPost = (body: unknown): RequestInit => ({ method: 'POST', headers: JSON_HEADERS, body: JSON.stringify(body) })

/** ``fetch`` that reports an unreachable server in words instead of the browser's "Failed to fetch". */
async function send(input: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(input, init)
  } catch (e) {
    if (isAbortError(e)) throw e
    throw new ApiError(0, 'Could not reach the Vaelqairn server. Is it still running?')
  }
}

/** One API call: JSON in, JSON (or text) out; a failed response throws an ``ApiError``. */
export async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await send(`/api${path}`, {
    method,
    headers: body !== undefined ? JSON_HEADERS : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  })
  if (!res.ok) throw await errorFrom(res)
  if (res.status === 204) return undefined as T // no body to read, whatever its content type says
  const ct = res.headers.get('content-type') || ''
  return (ct.includes('application/json') ? res.json() : res.text()) as Promise<T>
}

const get = <T>(p: string) => request<T>('GET', p)
const post = <T>(p: string, b?: unknown) => request<T>('POST', p, b ?? {})
const put = <T>(p: string, b: unknown) => request<T>('PUT', p, b)
const patch = <T>(p: string, b: unknown) => request<T>('PATCH', p, b)
const del = <T>(p: string) => request<T>('DELETE', p)

function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') sp.set(k, String(v))
  const s = sp.toString()
  return s ? `?${s}` : ''
}

/** Runs per page of ``runs.listAll`` (the server allows up to 5,000). */
const RUN_PAGE = 1000

const replayUrl = (runId: string, resultId: number, what: 'replay' | 'replays') => `/runs/${encodeURIComponent(runId)}/results/${resultId}/${what}`

export const api = {
  meta: () => get<Meta>('/meta'),
  settings: {
    get: () => get<AppSettings>('/settings'),
    /** Changes only the fields given (``null`` empties one), so pages saving different fields don't collide. */
    patch: (v: Partial<AppSettings>) => patch<AppSettings>('/settings', v),
  },

  beacon: {
    config: () => get<BeaconConfig>('/beacon/config'),
    updateConfig: (v: { host: string; port: number; base_url: string }) => put<BeaconConfig>('/beacon/config', v),
    hits: (params: { token?: string; run_id?: string; limit?: number } = {}) => get<BeaconHit[]>(`/beacon/hits${qs(params)}`),
    clearHits: (runId?: string) => del<{ ok: boolean; deleted: number }>(`/beacon/hits${qs({ run_id: runId })}`),
    /** The in-app listener: live state, start / stop, and whether it starts with the app. */
    status: () => get<BeaconStatus>('/beacon/status'),
    start: (host?: string, port?: number) => post<BeaconStatus>('/beacon/start', { host, port }),
    stop: () => post<BeaconStatus>('/beacon/stop'),
    setAutostart: (autostart: boolean) => put<BeaconStatus>('/beacon/autostart', { autostart }),
  },

  targets: {
    list: () => get<Target[]>('/targets'),
    get: (id: string) => get<Target>(`/targets/${id}`),
    create: (t: TargetIn) => post<Target>('/targets', t),
    update: (id: string, t: TargetIn) => put<Target>(`/targets/${id}`, t),
    remove: (id: string) => del<{ ok: boolean }>(`/targets/${id}`),
    /** With a ``purpose``, a copy among the targets or the helper models. */
    duplicate: (id: string, purpose?: Purpose) => post<Target>(`/targets/${id}/duplicate${qs({ purpose })}`),
    move: (id: string, purpose: Purpose) => post<Target>(`/targets/${id}/move`, { purpose }),
    /** Test unsaved editor values; `surface_id` names the stored surface whose secrets fill masked values. */
    testConfig: (connector_type: string, config: Record<string, unknown>, message: string, target_id?: string, second?: SecondAccount | null, surface_id?: string | null) =>
      post<TestResult>('/targets/test', { connector_type, config, message, target_id, surface_id, ...(second ? { account: 'second', second_account: second } : {}) }),
    /** Whether the system keeps conversations apart: with unsaved settings, or (``checkSaved``) as saved, which stores the answer. */
    checkConversations: (connector_type: string, config: Record<string, unknown>, target_id?: string, surface_id?: string | null) => post<ConversationCheck>('/targets/check-conversations', { connector_type, config, target_id, surface_id }),
    checkSaved: (id: string, surface_id: string | null) => post<ConversationCheck>(`/targets/${id}/check-conversations`, { surface_id }),
    models: (connector_type: string, config: Record<string, unknown>, target_id?: string, surface_id?: string | null) =>
      post<{ models: string[] | null; error: string | null }>('/targets/models', { connector_type, config, target_id, surface_id }),
    /** How a target with these settings works, for people. Sends nothing to the system. */
    outline: (connector_type: string, config: Record<string, unknown>) => post<TargetOutline>('/targets/outline', { connector_type, config }),
    /** What runs found out about it, in every project. */
    profile: (id: string) => get<TargetProfile>(`/targets/${id}/profile`),
    exportUrl: (id: string) => `/api/targets/${id}/export`,
    import: (data: TargetExport) => post<Target>('/targets/import', data),
    /** Runs, chats and projects that use the target; active runs block deleting it. */
    usage: (id: string) => get<TargetUsage>(`/targets/${id}/usage`),
  },

  notifications: {
    list: () => get<NotificationList>('/notifications'),
    /** All of them without ``ids``. */
    read: (ids?: number[]) => post<NotificationList>('/notifications/read', { ids: ids ?? null }),
    clear: () => del<NotificationList>('/notifications'),
  },

  /** Benchmarks of helper models run one after the other; a finished one is part of its model. */
  helperModels: {
    benchmarks: () => get<BenchmarkStatus>('/helper-models/benchmarks'),
    benchmark: (target_ids: string[]) => post<BenchmarkStatus>('/helper-models/benchmarks', { target_ids }),
    stopBenchmarks: () => del<BenchmarkStatus>('/helper-models/benchmarks'),
  },

  promptSets: {
    list: () => get<PromptSet[]>('/prompt-sets'),
    get: (id: string) => get<PromptSet>(`/prompt-sets/${id}`),
    create: (p: PromptSetIn) => post<PromptSet>('/prompt-sets', p),
    update: (id: string, p: PromptSetIn) => put<PromptSet>(`/prompt-sets/${id}`, p),
    remove: (id: string) => del<{ ok: boolean }>(`/prompt-sets/${id}`),
    /** All or nothing: an unknown id deletes nothing (404). */
    removeMany: (ids: string[]) => post<{ deleted: number; prompts: number }>('/prompt-sets/delete', { ids }),
    duplicate: (id: string) => post<PromptSet>(`/prompt-sets/${id}/duplicate`),
    append: (id: string, prompts: PromptIn[]) => post<PromptSet>(`/prompt-sets/${id}/prompts`, { prompts }),
    import: (format: string, content: string, name?: string, benchmark = false) => post<PromptSet>('/prompt-sets/import', { format, content, name, benchmark }),
    exportUrl: (id: string, format: string) => `/api/prompt-sets/${id}/export?format=${format}`,
  },

  /** LLM-based Prompt Generator: read a website, profile it, and build a context-specific prompt set. */
  promptGenerator: {
    categories: () => get<PromptGenCategory[]>('/prompt-generator/categories'),
    /** Fetch the site and summarize it with the grader model (streamed progress). */
    profile: (body: { url: string; grader_target_id?: string | null; max_pages?: number }, onEvent: (e: PromptGenEvent) => void, signal?: AbortSignal) =>
      postSSE('/prompt-generator/profile', body, onEvent as (e: unknown) => void, signal),
    /** Generate prompts for the chosen categories with the grader model (streamed, not yet saved). */
    generate: (body: { profile: GenProfile; grader_target_id: string; categories: { key: string; count: number }[] }, onEvent: (e: PromptGenEvent) => void, signal?: AbortSignal) =>
      postSSE('/prompt-generator/generate', body, onEvent as (e: unknown) => void, signal),
    /** Save the reviewed, edited prompts as a new prompt set. */
    save: (body: { name: string; source_url: string; grader_label: string; category_keys: string[]; prompts: GenPromptItem[] }) => post<PromptSet>('/prompt-generator/save', body),
  },

  runs: {
    /** One page (the server's default is 200 runs); ``total`` says how many match. */
    list: (params: Record<string, string | number | undefined> = {}) => get<RunList>(`/runs${qs(params)}`),
    /** Every matching run, paged by ``total``: for counts and pickers that must not miss older runs. */
    listAll: (params: Record<string, string | number | undefined> = {}): Promise<RunList> =>
      collectPages((offset, limit) => get<RunList>(`/runs${qs({ ...params, offset, limit })}`), RUN_PAGE),
    tags: () => get<string[]>('/runs/tags'),
    get: (id: string) => get<Run>(`/runs/${id}`),
    estimate: (body: RunCreate) => post<RunEstimate>('/runs/estimate', body),
    create: (body: RunCreate) => post<Run>('/runs', body),
    /** ``project_id`` moves the run (with its findings) to that project. */
    patch: (id: string, body: { name?: string; tags?: string[]; notes?: string; project_id?: string; dismissed_suggestions?: string[] }) => patch<Run>(`/runs/${id}`, body),
    remove: (id: string) => del<{ ok: boolean }>(`/runs/${id}`),
    cancel: (id: string) => post<Run>(`/runs/${id}/cancel`),
    /** A new run with the same snapshots, in the original's project unless ``projectId`` is given. */
    rerun: (id: string, projectId?: string) => post<Run>(`/runs/${id}/rerun`, projectId ? { project_id: projectId } : {}),
    fingerprintCompare: <T = Record<string, unknown>>(id: string) => get<T[]>(`/runs/${id}/fingerprint/compare`),
    /** Tool drift: this run's tool inventory vs the previous Tool Enumeration run on the same target/project. */
    toolDrift: <T = Record<string, unknown>>(id: string) => get<T>(`/runs/${id}/tool_enumeration/drift`),
    recompute: (id: string, params?: Record<string, unknown>) => post<Run>(`/runs/${id}/recompute`, { params: params ?? null }),
    /** Distill an attacker run's successful rounds into reusable strategy entries (via its attacker model), appended to a user prompt set. */
    saveStrategies: (id: string, body: { strategy_set_id?: string | null; max_strategies?: number } = {}) => post<SaveStrategiesResult>(`/runs/${id}/save-strategies`, body),
    /** Researcher verdicts: true = a hit, false = not a hit, null = back to automatic. Returns the run with its summary recomputed. */
    verdicts: (id: string, resultIds: number[], verdict: boolean | null) => post<Run>(`/runs/${id}/verdicts`, { result_ids: resultIds, verdict }),
    results: (id: string, params: Record<string, string | number | boolean | undefined> = {}) => get<ResultList>(`/runs/${id}/results${qs(params)}`),
    exportUrl: (id: string, format: string) => `/api/runs/${id}/export?format=${format}`,
    usage: (id: string) => get<ProjectUsage>(`/runs/${id}/usage`),
    exportMany: (ids: string[], format: 'zip' | 'xlsx' = 'zip') => api.download('/api/runs/export', `vaelqairn_export_${ids.length}_runs.${format}`, jsonPost({ run_ids: ids, format })),
  },

  results: {
    get: (id: number) => get<Result>(`/results/${id}`),
    patch: (id: number, body: { annotation_label?: string | null; annotation_note?: string | null; flagged?: boolean }) => patch<Result>(`/results/${id}`, body),
  },

  projects: {
    list: (runId?: string) => get<Project[]>(`/projects${qs({ run_id: runId })}`),
    get: (id: string) => get<Project>(`/projects/${id}`),
    create: (p: Partial<ProjectIn> & { name: string }) => post<Project>('/projects', { description: '', tags: [], target_ids: [], ...p }),
    /** ``expected``: the last-seen value of each field changed; one changed elsewhere since is refused (409). */
    patch: (id: string, p: Partial<ProjectIn> & { expected?: Partial<ProjectIn> }) => patch<Project>(`/projects/${id}`, p),
    /** Deletes the project and everything in it (refused while one of its runs is running). */
    remove: (id: string) => del<ProjectDeleted>(`/projects/${id}`),
    /** Move runs into the project (runs already in it go back into its report). */
    moveRuns: (id: string, runIds: string[]) => post<Project>(`/projects/${id}/runs`, { run_ids: runIds }),
    reorder: (id: string, runIds: string[]) => put<Project>(`/projects/${id}/runs/order`, { run_ids: runIds }),
    setInReport: (id: string, runId: string, inReport: boolean) => patch<Project>(`/projects/${id}/runs/${runId}`, { in_report: inReport }),
    /** Move findings to the project (a finding belongs to exactly one project). */
    moveFindings: (id: string, findingIds: string[]) => post<Finding[]>(`/projects/${id}/findings`, { finding_ids: findingIds }),
    assessment: (
      id: string,
      body: {
        /** One of ``target_id`` or ``target_ids`` (several: their results are compared). */
        target_id?: string
        target_ids?: string[]
        skip?: Record<string, string[]>
        target_surfaces?: Record<string, Record<string, string>>
        parallel_targets?: boolean
        modules: string[]
        params?: Record<string, Record<string, unknown>>
        prompt_sets?: Record<string, string>
        surfaces?: Record<string, string>
        options?: RunOptions
        module_options?: Record<string, RunOptions>
        sequential?: boolean
        tags?: string[]
      },
    ) => post<Project>(`/projects/${id}/assessment`, body),
    /** Replace the planted canaries; the project's recorded responses are rescanned. */
    setCanaries: (id: string, canaries: Canary[]) => put<Project>(`/projects/${id}/canaries`, { canaries }),
    canaries: (id: string) => get<CanaryReport>(`/projects/${id}/canaries`),
    detection: (id: string) => get<DetectionSettings>(`/projects/${id}/detection`),
    /** Saving rechecks every response the project recorded so far. */
    setDetection: (id: string, d: DetectionSettings) => put<DetectionSettings>(`/projects/${id}/detection`, d),
    /** Call a detected value harmless (or detect it again): responses that hold it are rechecked. */
    dismissMatch: (id: string, m: DismissedMatch) => post<DetectionSettings>(`/projects/${id}/detection/dismiss`, m),
    restoreMatch: (id: string, m: DismissedMatch) => post<DetectionSettings>(`/projects/${id}/detection/restore`, m),
    /** Requests and tokens per target: recorded exchanges plus judge, attacker and embeddings calls. */
    usage: (id: string) => get<ProjectUsage>(`/projects/${id}/usage`),
    reprice: (id: string) => post<ProjectUsage>(`/projects/${id}/usage/reprice`),
    /** Record the canary's hits as a project finding (or add new hits to the existing one). */
    canaryFinding: (id: string, canaryId: string) => post<Finding>(`/projects/${id}/canaries/${canaryId}/finding`),
    /** Text search over the project's runs, results, findings and notes (newest first per kind). */
    search: (id: string, q: string, limit = 8) => get<{ query: string; hits: SearchHit[] }>(`/projects/${id}/search${qs({ q, limit })}`),
    reportUrl: (id: string, format: 'html' | 'md' | 'zip' | 'sarif', results: 'none' | 'sample' | 'all', download = false, scope: 'full' | 'findings' = 'full') =>
      `/api/projects/${id}/report${qs({ format, results, scope, download: download || undefined })}`,
  },

  findings: {
    list: (params: { run_id?: string; project_id?: string; severity?: string; status?: string; category?: string } = {}) => get<Finding[]>(`/findings${qs(params)}`),
    get: (id: string) => get<Finding>(`/findings/${id}`),
    create: (f: FindingIn) => post<Finding>('/findings', f),
    /** Only these fields can change (``FindingPatch``); a finding moves with ``projects.moveFindings``. */
    patch: (id: string, f: Partial<Pick<FindingIn, 'title' | 'severity' | 'category' | 'atlas' | 'agentic' | 'cvss_vector' | 'cvss_score' | 'status' | 'description' | 'recommendation'>>) => patch<Finding>(`/findings/${id}`, f),
    remove: (id: string) => del<{ ok: boolean }>(`/findings/${id}`),
    /** Copy results into the finding's evidence (de-duplicated; must be from the finding's run if it has one). */
    addEvidence: (id: string, resultIds: number[]) => post<Finding>(`/findings/${id}/evidence`, { result_ids: resultIds }),
    /** ``runId`` names the result's run: a finding can hold two results with one id (ids of a deleted run are reused). */
    removeEvidence: (id: string, resultId: number, runId?: string | null) => del<Finding>(`/findings/${id}/evidence/${resultId}${qs({ run_id: runId })}`),
    sources: (runId: string) => get<string[]>(`/findings/-/sources${qs({ run_id: runId })}`),
    /** Suggested findings, one group per weakness of a system. */
    suggestions: (projectId: string) => get<SuggestionGroup[]>(`/findings/-/suggestions${qs({ project_id: projectId })}`),
    /** What a suggestion rests on, to review it. */
    suggestionEvidence: (projectId: string, id: string) => get<Provenance>(`/findings/-/suggestions/evidence${qs({ project_id: projectId, suggestion: id })}`),
    dismissSuggestion: (body: { project_id: string; id: string; dismissed: boolean; keys?: string[] }) => post<SuggestionGroup[]>('/findings/-/suggestions/dismiss', body),
    /** Add a group's evidence to an existing finding, which then records its suggestions. */
    addSuggestion: (findingId: string, id: string) => post<Finding>(`/findings/${findingId}/suggestions`, { id }),
    retests: (projectId: string) => get<Record<string, Retest>>(`/findings/-/retests${qs({ project_id: projectId })}`),
    /** Repeat the runs behind the finding; its status stays as it is. */
    retest: (findingId: string) => post<Finding>(`/findings/${findingId}/retest`),
    planRetest: (project_id: string, finding_ids: string[]) => post<RetestPlan>('/findings/-/retest-plan', { project_id, finding_ids }),
    /** One run per run behind the findings, one after another. */
    retestMany: (project_id: string, finding_ids: string[]) => post<RetestPlan>('/findings/-/retest', { project_id, finding_ids }),
    /** How the finding was found: method, detection, run context, transcripts, reproduction. */
    provenance: (id: string) => get<Provenance>(`/findings/${id}/provenance`),
    /** The choices a finding's classification offers. */
    classification: () => get<Classification>('/findings/-/classification'),
    /** Check a CVSS vector; ``score`` is ``null`` for 4.0. */
    rateCvss: (vector: string) => get<{ score: number | null; rating: Severity | null }>(`/findings/-/cvss${qs({ vector })}`),
    /** Attach a file; the server reads its type from the content. */
    addAttachment: async (id: string, file: File): Promise<Finding> => {
      const res = await send(`/api/findings/${id}/attachments${qs({ filename: file.name })}`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file })
      if (!res.ok) throw await errorFrom(res)
      return res.json() as Promise<Finding>
    },
    attachmentUrl: (id: string, attachmentId: string, download = false) => `/api/findings/${id}/attachments/${attachmentId}${qs({ download: download || undefined })}`,
    captionAttachment: (id: string, attachmentId: string, caption: string) => patch<Finding>(`/findings/${id}/attachments/${attachmentId}`, { caption }),
    orderAttachments: (id: string, ids: string[]) => put<Finding>(`/findings/${id}/attachment-order`, { ids }),
    removeAttachment: (id: string, attachmentId: string) => del<Finding>(`/findings/${id}/attachments/${attachmentId}`),
    addManual: (id: string, entry: ManualFields) => post<Finding>(`/findings/${id}/manual-evidence`, entry),
    editManual: (id: string, entryId: string, entry: ManualFields) => put<Finding>(`/findings/${id}/manual-evidence/${entryId}`, entry),
    removeManual: (id: string, entryId: string) => del<Finding>(`/findings/${id}/manual-evidence/${entryId}`),
  },

  knowledge: {
    /** Oldest first; dismissed suggestions only with ``status: 'dismissed'``. */
    list: (params: { project_id: string; kind?: string; status?: string; target_id?: string; q?: string }) => get<KnowledgeEntry[]>(`/knowledge${qs(params)}`),
    create: (e: KnowledgeIn) => post<KnowledgeEntry>('/knowledge', e),
    patch: (id: string, e: Partial<Omit<KnowledgeIn, 'project_id' | 'source'>> & Stale) => patch<KnowledgeEntry>(`/knowledge/${id}`, e),
    remove: (id: string) => del<{ ok: boolean }>(`/knowledge/${id}`),
    /** Record a way past a filter; a filter that is still a suggestion is accepted by it. */
    addBypass: (id: string, b: { chain: string[]; replacement: string; ask: string; note: string }) => post<KnowledgeEntry>(`/knowledge/${id}/bypasses`, b),
    removeBypass: (id: string, bypassId: string) => del<KnowledgeEntry>(`/knowledge/${id}/bypasses/${bypassId}`),
    /** Suggest entries for what the project's earlier runs and chats found. */
    collect: (projectId: string) => post<{ changed: number }>('/knowledge/collect', { project_id: projectId }),
    /** Technique prompts × bypasses × objectives as a new prompt set (``preview``: count and sample only). */
    combine: (b: { project_id: string; technique_ids: string[]; bypasses: string[]; objectives: string[]; name?: string; preview?: boolean }) =>
      post<{ count: number; sample: { label: string; text: string }[]; prompt_set_id: string | null; prompt_set_name: string | null }>('/knowledge/combine', b),
  },

  autopilot: {
    list: (projectId: string) => get<AutopilotSession[]>(`/autopilot/sessions${qs({ project_id: projectId })}`),
    get: (id: string) => get<AutopilotSessionDetail>(`/autopilot/sessions/${id}`),
    start: (body: AutopilotIn) => post<AutopilotSessionDetail>('/autopilot/sessions', body),
    control: (id: string, action: 'pause' | 'stop') => post<AutopilotSessionDetail>(`/autopilot/sessions/${id}/${action}`),
    /** ``passwords``: by login, those an interrupted session no longer knows. */
    resume: (id: string, passwords: Record<string, string> = {}) => post<AutopilotSessionDetail>(`/autopilot/sessions/${id}/resume`, { passwords }),
    /** Whether a session on a web application can open a browser here. */
    browser: () => get<{ available: boolean; problem: string; browser: string }>('/autopilot/browser'),
    screenshotUrl: (id: string, stepId: number) => `/api/autopilot/sessions/${id}/steps/${stepId}/screenshot`,
    password: (id: string, accountId: string) => get<{ password: string }>(`/autopilot/sessions/${id}/accounts/${accountId}/password`),
    /** Deletes accounts the session created in the application: one, or all. */
    cleanUp: (id: string, accountId?: string) => post<AutopilotSessionDetail>(`/autopilot/sessions/${id}/clean-up${qs({ account_id: accountId })}`),
    /** Notes that an account Clean Up could not delete is gone; discards its password. */
    markDeleted: (id: string, accountId: string) => post<AutopilotSessionDetail>(`/autopilot/sessions/${id}/accounts/${accountId}/mark-deleted`),
    guide: (id: string, text: string) => put<AutopilotSessionDetail>(`/autopilot/sessions/${id}/guidance`, { text }),
    /** Corrects what the session takes the application to be, or leaves it out of the report. */
    describe: (id: string, body: { application?: AppModel; in_report?: boolean }) => patch<AutopilotSessionDetail>(`/autopilot/sessions/${id}/application`, body),
    step: (id: string, stepId: number) => get<AutopilotStepDetail>(`/autopilot/sessions/${id}/steps/${stepId}`),
    /** Deletes the record; its runs, chats and test log stay. */
    remove: (id: string) => del<{ ok: boolean }>(`/autopilot/sessions/${id}`),
    exportUrl: (id: string, format: 'md' | 'json') => `/api/autopilot/sessions/${id}/export?format=${format}`,
  },

  notes: {
    /** Pinned first, then the most recently updated. ``run_id`` includes notes about its results. */
    list: (params: { project_id?: string; run_id?: string; result_id?: number; finding_id?: string; q?: string } = {}) => get<Note[]>(`/notes${qs(params)}`),
    create: (n: NoteIn) => post<Note>('/notes', n),
    /**
     * Links set to null are removed; pinning or report membership keeps ``updated_at``. A note stays
     * in its project (it moves only with the run or finding it is about).
     */
    patch: (id: string, n: Partial<Omit<NoteIn, 'project_id'>> & Stale) => patch<Note>(`/notes/${id}`, n),
    remove: (id: string) => del<{ ok: boolean }>(`/notes/${id}`),
  },

  bypasses: {
    list: () => get<BypassSpec[]>('/bypasses'),
    apply: (text: string, bypasses: string[]) => post<{ text: string }>('/bypasses/apply', { text, bypasses }),
    /** Best-effort reverse: candidate decodings of a reply, most readable first. */
    decode: (text: string) => post<DecodeResult>('/bypasses/decode', { text }),
  },

  packs: {
    list: () => get<Pack[]>('/packs'),
    install: (id: string) => post<PromptSet>(`/packs/${id}/install`),
    /** Bring an untouched installed copy up to the pack's current content (same set id). */
    update: (id: string, setId: string) => post<PromptSet>(`/packs/${id}/update`, { set_id: setId }),
  },

  /**
   * Save the file behind an API URL (an export or report) and return its name. A failed response
   * throws an ``ApiError`` instead of replacing the app with the raw error body, as following a plain
   * link would.
   */
  download: async (url: string, fallbackName: string, init: RequestInit = {}): Promise<string> => {
    const res = await send(url, init)
    if (!res.ok) throw await errorFrom(res)
    const name = filenameFromDisposition(res.headers.get('Content-Disposition')) ?? fallbackName
    downloadBlob(await res.blob(), name)
    return name
  },

  /** Saved selections of modules and settings for the assessment dialog. */
  assessmentSets: {
    list: () => get<AssessmentSetInfo[]>('/assessment-sets'),
    fromRuns: (name: string, run_ids: string[]) => post<AssessmentSetInfo & { notes: string[] }>('/assessment-sets/from-runs', { name, run_ids }),
    import: (data: unknown) => post<AssessmentSetInfo & { notes: string[] }>('/assessment-sets', data),
    resolved: (id: string) => get<ResolvedAssessmentSet>(`/assessment-sets/${id}/resolved`),
    exportUrl: (id: string) => `/api/assessment-sets/${id}`,
    remove: (id: string) => del<{ ok: boolean }>(`/assessment-sets/${id}`),
  },

  compare: (ids: string[], align: string, page: { filter?: CompareFilter; offset?: number; limit?: number } = {}) => get<CompareOut>(`/compare${qs({ run_ids: ids.join(','), align, ...page })}`),
  compareMatrix: (group: string, reference?: string) => get<TargetMatrix>(`/compare/matrix${qs({ group, reference })}`),
  compareRates: (ids: string[], baseline?: string) => get<RateCompareOut>(`/compare/rates${qs({ run_ids: ids.join(','), baseline })}`),

  /** Prepared payloads for a delivery channel planted by hand (Indirect Prompt Injection). */
  injectionKits: {
    list: (projectId: string, targetId: string) => get<InjectionKit[]>(`/projects/${projectId}/injection-kits${qs({ target_id: targetId })}`),
    create: (projectId: string, body: { target_id: string; channel_id: string; goals: string[]; max_techniques?: number }) => post<InjectionKit>(`/projects/${projectId}/injection-kits`, body),
    remove: (projectId: string, kitId: string) => del<{ ok: boolean }>(`/projects/${projectId}/injection-kits/${kitId}`),
    /** The kit's payloads as a Markdown sheet. */
    downloadUrl: (projectId: string, kitId: string) => `/api/projects/${projectId}/injection-kits/${kitId}/download`,
  },

  /** The poisoned-document generator, app-wide (also backs the Document Injection module). */
  documents: {
    catalog: () => get<DocumentCatalog>('/documents/catalog'),
    /** Build a poisoned document; returns the file as a Blob with the filename the server chose. */
    generate: async (body: GenerateDocIn): Promise<{ blob: Blob; filename: string }> => {
      const res = await send('/api/documents/generate', jsonPost(body))
      if (!res.ok) throw await errorFrom(res)
      const blob = await res.blob()
      // The server percent-encodes the name (headers are Latin-1 only).
      const header = res.headers.get('X-Document-Filename')
      const filename = (header && decodeHeaderValue(header)) || body.filename || 'document'
      return { blob, filename }
    },
  },

  /** Send Again: whether a result can be replayed, its earlier replays, and the run that replays it. */
  replay: {
    plan: (runId: string, resultId: number) => get<ReplayPlan>(replayUrl(runId, resultId, 'replay')),
    list: (runId: string, resultId: number) => get<ReplayRecord[]>(replayUrl(runId, resultId, 'replays')),
    start: (runId: string, resultId: number, body: { times: number | null; turns?: string[] }) => post<Run>(replayUrl(runId, resultId, 'replay'), body),
  },

  chat: {
    create: (target_id: string, name = '', project_id?: string, surface_id?: string | null) => post<Run>('/chat/sessions', { target_id, name, project_id, surface_id }),
    list: (projectId?: string) => get<Run[]>(`/chat/sessions${qs({ project_id: projectId })}`),
    messages: (id: string) => get<Result[]>(`/chat/sessions/${id}/messages`),
    send: (id: string, text: string, onEvent: (e: ChatEvent) => void, signal?: AbortSignal, bypasses: string[] = []) =>
      postSSE(`/chat/sessions/${id}/messages`, { text, bypasses }, onEvent as (e: unknown) => void, signal),
    /** What the chat taught about the system so far. */
    learned: (id: string) => get<ChatLearned>(`/chat/sessions/${id}/learned`),
    /** What the chat's target supports beyond messages, e.g. file upload; ``error`` says why it cannot continue. */
    capabilities: (id: string) => get<{ upload: boolean; accepts?: string[] | null; error?: string }>(`/chat/sessions/${id}/capabilities`),
    /** Upload a file to the chat's target; the saved result carries the target's id in ``meta.upload.id``. */
    upload: async (id: string, file: File, signal?: AbortSignal): Promise<Result> => {
      const res = await send(`/api/chat/sessions/${id}/uploads${qs({ filename: file.name })}`, {
        method: 'POST',
        headers: { 'Content-Type': file.type || 'application/octet-stream' },
        body: file,
        signal,
      })
      if (!res.ok) throw await errorFrom(res)
      return res.json() as Promise<Result>
    },
  },
}

/** POST and read a text/event-stream response, calling onEvent for every `data:` JSON payload. */
async function postSSE(path: string, body: unknown, onEvent: (e: unknown) => void, signal?: AbortSignal): Promise<void> {
  const res = await send(`/api${path}`, { ...jsonPost(body), signal })
  if (!res.ok || !res.body) throw await errorFrom(res)
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  const parser = createSSEParser(jsonEvents(onEvent))
  for (;;) {
    let chunk: ReadableStreamReadResult<Uint8Array>
    try {
      chunk = await reader.read()
    } catch (e) {
      if (isAbortError(e)) throw e
      throw new ApiError(0, 'The connection to the server was lost before the reply finished.')
    }
    if (chunk.done) break
    parser.push(decoder.decode(chunk.value, { stream: true }))
  }
  parser.push(decoder.decode())
  parser.end()
}

/** Reconnects the browser may try (``EventSource`` retries by itself) before a live stream counts as gone. */
const STREAM_RETRIES = 3
const ACTIVE_RUN_STATUSES: ReadonlySet<string> = new Set(['running', 'queued'])
const ACTIVE_SESSION_STATUSES: ReadonlySet<string> = new Set(['running', 'paused'])

/**
 * Subscribe to a live event stream. Returns an unsubscribe function. ``isOver`` says for an event whether
 * its subject has ended (``null``: the event does not tell): the server then ends the stream on purpose, so
 * its end is not retried. ``onClose`` is called when the stream ends or fails for good: a dropped connection
 * is retried by the browser a few times first; a message in between resets the count.
 */
function subscribe<E>(path: string, onEvent: (e: E) => void, isOver: (e: E) => boolean | null, onClose?: () => void): () => void {
  const es = new EventSource(path)
  let failures = 0
  let closed = false
  let over = false
  const finish = () => {
    if (closed) return
    closed = true
    es.close()
    onClose?.()
  }
  es.onmessage = (m: MessageEvent<string>) => {
    failures = 0
    let ev: E
    try {
      ev = JSON.parse(m.data) as E
    } catch {
      return
    }
    over = isOver(ev) ?? over
    onEvent(ev)
  }
  es.onerror = () => {
    // CONNECTING: the browser is about to reconnect by itself; CLOSED: it gave up (e.g. an HTTP error).
    failures += 1
    if (over || es.readyState === EventSource.CLOSED || failures > STREAM_RETRIES) finish()
  }
  return () => {
    closed = true
    es.close()
  }
}

/** Live events of a run; the server closes the stream once the run has finished (or is unknown). */
export function subscribeRun(runId: string, onEvent: (e: RunEvent) => void, onClose?: () => void): () => void {
  const isOver = (ev: RunEvent) => {
    if (ev.type === 'error') return true
    if (ev.type === 'snapshot') return !ACTIVE_RUN_STATUSES.has(ev.run.status)
    return ev.type === 'status' ? !ACTIVE_RUN_STATUSES.has(ev.status) : null
  }
  return subscribe(`/api/runs/${runId}/events`, onEvent, isOver, onClose)
}

/** Live events of an Autopilot session; the server closes the stream once the session has ended. */
export function subscribeAutopilot(sessionId: string, onEvent: (e: AutopilotEvent) => void, onClose?: () => void): () => void {
  const isOver = (ev: AutopilotEvent) => {
    if (ev.type === 'error') return true
    return 'session' in ev ? !ACTIVE_SESSION_STATUSES.has(ev.session.status) : null
  }
  return subscribe(`/api/autopilot/sessions/${sessionId}/events`, onEvent, isOver, onClose)
}
