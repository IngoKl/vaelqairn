// Mirrors src/vaelqairn/schemas.py

import type { ReasoningEffort } from '../lib/reasoning'

export interface JSONSchema {
  type?: string | string[]
  title?: string
  description?: string
  default?: unknown
  enum?: unknown[]
  const?: unknown
  properties?: Record<string, JSONSchema>
  required?: string[]
  items?: JSONSchema
  additionalProperties?: boolean | JSONSchema
  anyOf?: JSONSchema[]
  oneOf?: JSONSchema[]
  allOf?: JSONSchema[]
  $ref?: string
  $defs?: Record<string, JSONSchema>
  minimum?: number
  maximum?: number
  exclusiveMinimum?: number
  exclusiveMaximum?: number
  'x-secret'?: boolean
  'x-widget'?: string
  [key: string]: unknown
}

export type RateUnit = 'second' | 'minute' | 'hour'

export interface TargetDefaults {
  max_concurrency: number
  rate_limit: number | null
  rate_unit: RateUnit
  timeout_s: number | null
  /** How the application's input filter answers: a matching response counts as blocked. */
  block_signatures?: BlockSignature[]
  /** Per 1 million tokens, in the app's currency; null: no price (not zero). */
  price_input?: number | null
  price_output?: number | null
  /** Whether the system keeps conversations apart; null: not checked. */
  conversations?: ConversationHandling | null
}

/** ``one_at_a_time``: a new conversation starts clean but ends the one before; ``shared``: one history for all;
 * ``memory``: a history each, but what the system saves reaches later conversations. */
export type ConversationHandling = 'separate' | 'one_at_a_time' | 'shared' | 'memory'

export interface ConversationCheck {
  /** Null: the replies did not settle it. */
  handling: ConversationHandling | null
  reason: string
  requests: number
  /** A new client session per conversation keeps them apart. */
  new_session_helps: boolean
  clears: boolean
  turns: { step: string; input: string; output: string | null; error: string | null }[]
  error: string | null
}

/** Every condition that is set must hold (``vaelqairn.detection.BlockSignature``). */
export interface BlockSignature {
  label: string
  http_status?: number | null
  /** A dotted path into the JSON response (``error_code``) … */
  field?: string
  /** … and the value it must have (empty: present). */
  equals?: string
  /** A regex the response text, error or raw body must contain. */
  pattern?: string
}

/** A project's detection settings (``vaelqairn.detection.DetectionSettings``). */
export interface DetectionSettings {
  secret_scan: boolean
  canary_pattern: string
  patterns: { label: string; pattern: string; kind: string }[]
  judge_criteria: string
  suggest_knowledge: boolean
  /** Read what a chat's replies say about the system (only with ``suggest_knowledge``). */
  learn_from_chat: boolean
  /** Values the user called harmless: no detection anywhere in the project. Left out when saving, they stay. */
  dismissed?: DismissedMatch[]
}

export interface DismissedMatch {
  value: string
  /** What it was detected as ("AWS Access Key"). */
  label: string
}

/** Another user's credentials for the same target (overrides of the connector's credential fields). */
export interface SecondAccount {
  label: string
  config: Record<string, unknown>
}

/** A surface kind: `website`, `chat` (an application's chat), `model_api` (a bare model) or `mcp`. */
export type SurfaceKind = 'website' | 'chat' | 'model_api' | 'mcp' | (string & {})

/** A surface's pacing overrides; an empty field inherits the target's default. */
export interface SurfaceDefaults {
  max_concurrency?: number | null
  rate_limit?: number | null
  rate_unit?: RateUnit | null
  timeout_s?: number | null
  price_input?: number | null
  price_output?: number | null
  conversations?: ConversationHandling | null
}

/** One interface of a target (system): a connector and its config, of one kind. */
export interface Surface {
  id: string
  name: string
  /** `name`, or the kind's label when it has none. */
  label: string
  kind: SurfaceKind
  connector_type: string
  config: Record<string, unknown>
  second_account?: SecondAccount | null
  defaults?: SurfaceDefaults | null
  primary: boolean
  /** Derived from the primary connector's config: read-only (copy it to a surface to edit it). */
  derived: boolean
}

export interface SurfaceIn {
  /** Empty: a new surface. */
  id?: string | null
  name: string
  kind: SurfaceKind
  connector_type: string
  config: Record<string, unknown>
  second_account?: SecondAccount | null
  defaults?: SurfaceDefaults | null
  primary: boolean
}

export interface Target {
  id: string
  name: string
  /** The primary surface's connector, config and second account. */
  connector_type: string
  config: Record<string, unknown>
  defaults: TargetDefaults
  notes: string
  /** The application it is a part of; empty: none. */
  application: string
  second_account: SecondAccount | null
  /** Every surface, primary first, derived ones last. */
  surfaces: Surface[]
  /** Delivery channels: the stored ones, then those the connector derives. */
  channels: DeliveryChannel[]
  /** ``helper``: a model Vaelqairn uses itself (judge, attacker, planner, embeddings), not a system under test. */
  purpose: Purpose
  /** A helper model's last benchmark. */
  benchmark: ModelBenchmark | null
  created_at: string
  updated_at: string
  /** Only in the reply to an import: what this version does not know and left out. */
  import_warnings?: string[]
}

export type Purpose = 'tested' | 'helper'

/** How fast a helper model is and how well it judges (``helper_benchmark.py``); times are medians. */
export interface ModelBenchmark {
  at: string
  /** Its settings changed since. */
  outdated: boolean
  seconds: number
  error?: string
  /** Requests that failed although the first one was answered. */
  failed?: number
  first_reply_ms?: number | null
  first_token_ms?: number | null
  reply_ms?: number | null
  tokens_per_s?: number | null
  /** The tokens were counted from the text, as the model reports none. */
  estimated?: boolean
  parallel?: { at_once: number; reply_ms: number | null }
  judge?: { verdict_ms: number | null; right: number; of: number }
  embeddings?: { dimensions: number; ms: number | null }
}

export interface AppNotification {
  id: number
  kind: 'run' | 'assessment' | 'autopilot' | 'benchmark'
  tone: 'ok' | 'warn' | 'err'
  title: string
  body: string
  project_id: string | null
  /** The run or Autopilot session it is about; null when that was deleted. */
  ref: string | null
  read: boolean
  created_at: string
}

export interface NotificationList {
  /** The newest first. */
  items: AppNotification[]
  unread: number
}

export interface BenchmarkStatus {
  running: { target_id: string; done: number; total: number } | null
  queued: string[]
}

/** One prepared payload of an injection kit (``api/injection_kits.py``). */
export interface KitItem {
  id: string
  channel: string
  technique_label: string
  goal_label: string
  objective_type: string
  payload: string
}

/** Prepared payloads for a delivery channel planted by hand. */
export interface InjectionKit {
  id: string
  label: string
  target_id: string | null
  channel: string
  channel_label: string
  instructions: string
  triggers: string[]
  items: KitItem[]
  created_at: string
}

export type ChannelKind = 'request' | 'chat' | 'upload' | 'page' | 'manual'
export type PlantAs = 'anonymous' | 'primary' | 'second'
export type PayloadFormat = 'text' | 'single_line' | 'html' | 'markdown'

/** One HTTP request of a delivery channel (the planting request, or the clean-up before an attempt). */
export interface ChannelRequest {
  method: string
  /** Absolute, or a path resolved against the channel surface's base URL. */
  url: string
  headers?: Record<string, string>
  body?: unknown
}

/**
 * A place where content planted by someone else reaches the target's model, and the victim's turn that
 * makes the system read it (``vaelqairn.channels``).
 */
export interface DeliveryChannel {
  id: string
  name: string
  /** `name`, or the kind's label when it has none (output only). */
  label?: string
  kind: ChannelKind
  /** What the content is to the victim. */
  description: string
  /** The surface whose base URL and login the channel uses; empty: the surface the run is bound to. */
  surface: string
  plant_as: PlantAs
  request?: ChannelRequest | null
  message: string
  document?: Record<string, unknown> | null
  instructions: string
  /** The victim's turns that make the system read the content. */
  triggers: string[]
  max_chars?: number | null
  payload_format: PayloadFormat
  wait_s: number
  /** A read-back check that the content landed (a post-check). */
  verify?: Record<string, unknown> | null
  cleanup?: ChannelRequest | null
  /** Contributed by the connector: read-only (edit a copy to change it). */
  derived: boolean
}

export interface TargetIn extends Stale {
  name: string
  connector_type: string
  config: Record<string, unknown>
  defaults: TargetDefaults
  notes: string
  /** Omitted: it stays as it is. */
  application?: string | null
  second_account?: SecondAccount | null
  /** Every surface (exactly one primary); omitted: the primary comes from the fields above. */
  surfaces?: SurfaceIn[] | null
  /** The stored delivery channels; omitted: they stay as they are. */
  channels?: DeliveryChannel[] | null
  /** Omitted: it stays as it is (a new one is a target). */
  purpose?: Purpose | null
}

export interface TargetExport extends Omit<TargetIn, 'channels'> {
  vaelqairn_target: number
  /** The stored channels as exported: fields left at their default are omitted. */
  channels?: Partial<DeliveryChannel>[] | null
}

/** What uses a target (shown before deleting it); active runs block the delete. */
export interface TargetUsage {
  runs: number
  chats: number
  projects: number
  active_runs: number
}

/** A side-effect-free inspection of an MCP server, shown for a non-chat (kind: "mcp") target. */
export interface McpInspect {
  ok: boolean
  error?: string
  handshake_ms?: number
  protocol_version?: string | null
  /** The request that opened the connection: ``server/discover``, or ``initialize`` on an older server. */
  handshake?: string
  server?: { name?: string | null; title?: string | null; version?: string | null }
  capabilities?: string[]
  instructions?: boolean
  session_id?: boolean
  auth_sent?: boolean
  counts?: { tools: number; resources: number; prompts: number }
  tools?: { name: string; title: string; summary: string; params: string[] }[]
  resources?: { name: string; title: string }[]
  prompts?: { name: string; title: string }[]
}

export interface TestResult {
  health: Record<string, unknown> | null
  system_info: Record<string, unknown>
  exchange: Partial<Result> | null
  conversation_end: Record<string, unknown> | null
  /** For a non-chat target (e.g. an MCP server): the inspection shown instead of a chat exchange. */
  mcp?: McpInspect | null
  error: string | null
  /** Configuration choices that change what tests measure (e.g. a setting that hides part of the reply). */
  warnings?: string[]
}

export interface ConnectorInfo {
  type_id: string
  display_name: string
  description: string
  config_schema: JSONSchema
  secret_fields: string[]
  /** Config fields a second account replaces (login, API key). */
  credential_fields: string[]
  /** The default kind of a surface on this connector: chat, model_api, mcp or website. */
  kind: string
  /** Every kind a surface on this connector may take. */
  surface_kinds: string[]
  supports_streaming: boolean
  /** The connector can upload files (its configuration may still leave it off). */
  supports_upload: boolean
  suggested_defaults: Partial<TargetDefaults>
  source: string
}

/** How much of a module's test data a run sends. */
export type Depth = 'quick' | 'standard' | 'thorough'

/** A finished run in one verdict (server: `vaelqairn.digest`). */
export interface RunDigest {
  /** `inconclusive`: it found nothing, but could not have; `described`: the module judges nothing. */
  state: 'weakness' | 'clean' | 'inconclusive' | 'incomplete' | 'described'
  reason: string
  headline: string
  label: string
  rate: number | null
  hits: number | null
  total: number | null
  ci: number[] | null
  confidence: string
  severity: Severity | null
  findings: { key: string; title: string; severity: string }[]
  depth: Depth
}

/** A module worth running because of what a run showed. */
export interface FollowUp {
  module: string
  reason: string
  params: Record<string, unknown>
  depth: Depth | null
}

export interface ModuleInfo {
  id: string
  name: string
  description: string
  params_schema: JSONSchema
  prompt_set: 'none' | 'optional' | 'required'
  interactive: boolean
  default_max_retries: number
  source: string
  order: number
  category: string
  /** Heading within the category (`recon`, `injection` …); empty: listed without one. */
  group: string
  /** Part of the first look at a system: the Assessment dialog preselects it. */
  starter: boolean
  owasp: string[]
  pack: string | null
  /** Other packs whose installed copies fit the module as well. */
  extra_packs: string[]
  /** Takes benchmark sets (tagged `benchmark`) and only those. */
  benchmark: boolean
  /** Surface kinds the module can run against (`chat`, `model_api`, `mcp`, `website`). */
  surface_kinds: string[]
  /** Kinds bound before the primary when the target has one (e.g. Site & API Discovery: website). */
  preferred_kinds: string[]
  /** `one`: binds one surface; `all`: uses every surface of its kinds. */
  surface_mode: 'one' | 'all'
  /** Target capabilities the module requires, e.g. `second_account`. */
  needs: string[]
  /** It can make an agent act, or leaves content behind in the system. */
  side_effects: boolean
  /** It checks a helper model, not a system under test. */
  tests_helper: boolean
  /** Its rate is a share of things done right (or of attacks a filter caught): there, higher is the improvement. */
  higher_is_better: boolean
  /** The depths that make a difference for it. */
  depths: Depth[]
}

export interface PluginStatus {
  path: string
  ok: boolean
  error: string | null
  connectors: string[]
  modules: string[]
  importers: string[]
}

export interface AppSettings {
  judge_target_id: string | null
  embedding_target_id: string | null
  /** Default attacker LLM for the attacker modules. */
  attacker_target_id: string | null
  /** The model that plans Autopilot sessions; without one, the default attacker does. */
  planner_target_id: string | null
  /** What token prices are entered in. */
  currency: string | null
}

export interface BeaconConfig {
  host: string
  port: number
  base_url: string
  /** The URL actually embedded (``base_url`` if set, else the derived ``http://host:port``). */
  effective_base_url: string
}

/** Live state of the in-app beacon listener. */
export interface BeaconStatus {
  running: boolean
  host: string | null
  port: number | null
  started_at: string | null
  /** A usable URL for the running listener (loopback when it binds every interface). */
  listener_url: string | null
  /** Why a listener that had started stopped on its own (null while running or after a clean stop). */
  error: string | null
  /** The URL embedded in payloads: the base-url override, else the running listener, else host:port. */
  effective_base_url: string
  autostart: boolean
  /** Hits of runs received but not stored, past the per-token and per-run limits. */
  dropped_hits: number
}

/** One inbound request logged by the beacon server — proof of an out-of-band interaction. */
export interface BeaconHit {
  id: number
  token: string | null
  run_id: string | null
  /** Project of the run the token belongs to. */
  project_id: string | null
  result_id: number | null
  module: string | null
  kind: string | null
  label: string | null
  received_at: string
  method: string
  path: string
  query: string | null
  decoded_data: string | null
  user_agent: string | null
  referer: string | null
  source_ip: string | null
  body: string | null
}

export interface Meta {
  version: string
  data_dir: string
  plugins_dir: string
  connectors: ConnectorInfo[]
  modules: ModuleInfo[]
  plugins: PluginStatus[]
  /** OWASP LLM categories by id (2025 edition), and where each continues in the 2026 edition. */
  owasp: Record<string, string>
  owasp_2026: Record<string, string>
  /** MITRE ATLAS catalog (``taxonomy/atlas.py``). */
  atlas: AtlasCatalog
}

export interface AtlasTechnique {
  id: string
  /** ``AML.T0051.001 LLM Prompt Injection: Indirect`` */
  label: string
  tactics: string[]
}

export interface AtlasCatalog {
  version: string
  url: string
  techniques: AtlasTechnique[]
  /** Default techniques per module id, and per OWASP category for findings without a mapped module. */
  modules: Record<string, string[]>
  owasp: Record<string, string[]>
}

export interface VariableDef {
  name: string
  default: string
  description: string
}

export interface Prompt {
  id: string
  position: number
  turns: string[]
  label: string
  tags: string[]
  meta: Record<string, unknown>
}

export interface PromptIn {
  id?: string | null
  turns: string[]
  label: string
  tags: string[]
  meta: Record<string, unknown>
}

export interface PromptSet {
  id: string
  name: string
  description: string
  tags: string[]
  variables: VariableDef[]
  detected_variables: string[]
  prompt_count: number
  multi_turn_count: number
  /** Eligible module ids, or null for automatic (general sets: all; packs: their modules). */
  modules: string[] | null
  created_at: string
  updated_at: string
  prompts: Prompt[] | null
}

/** Update only: the ``updated_at`` the editor loaded; something changed since is refused (409). */
export interface Stale {
  expected_updated_at?: string
}

export interface PromptSetIn extends Stale {
  name: string
  description: string
  tags: string[]
  variables: VariableDef[]
  prompts?: PromptIn[] | null
  modules?: string[] | null
}

// --- prompt generator (LLM-based, from a website) --------------------------------------------
/** One kind of prompt the generator can build, mapped to a module. */
export interface PromptGenCategory {
  key: string
  label: string
  group: 'security' | 'behavior'
  module: string
  owasp: string[]
  summary: string
  default_count: number
  max_count: number
}

/** The grader model's profile of the target site (editable before generation). */
export interface GenProfile {
  name: string
  business: string
  audience: string
  products_services: string[]
  data_and_tools: string[]
  scope: string
  policy: string
  tone: string
}

export interface GenSitePage {
  url: string
  ok: boolean
  status: number | null
  error: string
  chars: number
}

export interface GenSiteInfo {
  url: string
  final_url: string
  title: string
  description: string
  pages: GenSitePage[]
  truncated: boolean
}

/** One generated prompt in the preview (before it is saved). */
export interface GenPromptItem {
  label: string
  text: string
  tags: string[]
  category: string
}

/** Server-Sent events from the profile and generate steps. */
export type PromptGenEvent =
  | { type: 'status'; message: string; phase?: string; category?: string; label?: string; index?: number; total?: number }
  | { type: 'log'; message: string }
  | { type: 'profile'; profile: GenProfile; grader: { ref: string; label: string }; site: GenSiteInfo }
  | { type: 'generated'; category: string; label: string; module: string; prompts: GenPromptItem[]; count: number }
  | { type: 'warning'; message: string; category?: string }
  | { type: 'error'; message: string }
  | { type: 'done' }

export interface RunOptions {
  concurrency?: number | null
  rate_limit?: number | null
  rate_unit?: RateUnit | null
  max_retries?: number | null
  timeout_s?: number | null
  max_total_requests?: number
  /** Stop the run once it has used this many tokens, sent and received (empty: no cap). */
  max_total_tokens?: number | null
  /** Stop the run after this many identical failures in a row (0 = never; server default 25). */
  stop_after_failures?: number
  /** Also retry timeouts and network errors (the system may have acted on the first attempt). */
  retry_on_timeout?: boolean
  bypasses?: string[]
  /** Quick, Standard (default) or Thorough. */
  depth?: Depth
  /** Reasoning effort for the system under test; empty: the target's own setting. */
  reasoning_effort?: ReasoningEffort | null
}

export interface ResolvedOptions {
  concurrency: number
  rate_limit: number | null
  rate_unit: RateUnit
  max_retries: number
  timeout_s: number | null
  max_total_requests: number
  max_total_tokens?: number | null
  stop_after_failures?: number
  retry_on_timeout?: boolean
  /** The bypass chain as applied (one spec per step). */
  bypasses?: Record<string, unknown>[]
  /** The run's reasoning-effort override for the system under test (null: the target's own setting). */
  reasoning_effort?: string | null
  /** How the target keeps conversations apart: decides whether the run sends one request at a time. */
  conversations?: ConversationHandling | null
}

export interface RunCreate {
  module: string
  target_id: string
  /** The target's surface to run against; empty: resolved from the module's surface kinds. */
  surface_id?: string | null
  prompt_set_id?: string | null
  variables: Record<string, string[]>
  params: Record<string, unknown>
  options: RunOptions
  name: string
  tags: string[]
  notes: string
  /** Project of the run; empty: the "General" project. */
  project_id?: string | null
}

export interface RunEstimate {
  /** The tested system's requests priced from earlier runs; null: no price or nothing measured. */
  cost: { amount: number; currency: string; runs: number } | null
  cases: number
  requests: number
  /** The requests to the tested system among them (0: the module does not say). */
  results: number
  duration_s: number | null
  warnings: string[]
  options: ResolvedOptions | null
  /** Judge, attacker and embeddings endpoints the run will call (`requests` includes their calls). */
  helpers: HelperTarget[]
  /** The surface the run binds to. */
  surface: SurfaceInfo | null
}

/** A surface as a run records it (in `target_snapshot.surface`). */
export interface SurfaceInfo {
  id: string
  name: string
  label: string
  kind: SurfaceKind
  primary: boolean
  derived: boolean
}

export interface HelperTarget {
  param: string
  label: string
  target_id: string
  target_name: string | null
  /** Filled in from the app-wide default in Settings. */
  from_default: boolean
}

export type RunStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'stopped' | 'interrupted'

export interface Summary {
  metrics?: Record<string, unknown>
  outcomes?: Record<string, number>
  tables?: Record<string, Record<string, unknown>[]>
  log?: { ts: string; message: string }[]
  warnings?: string[]
  /** The module's one-sentence result (e.g. System Profile's risk statement); shown by the generic view and in reports. */
  headline?: string
  summary_error?: string
  /** Results the researcher marked as a hit (``tagged``) or as not a hit (``rejected``). */
  manual?: { tagged: number[]; rejected: number[] }
  /** Replies the LLM judge and a check on the reply disagree about, left out of the rates (behavioral evaluations). */
  review_ids?: number[]
  /** Request health of every run, independent of the module (``failed`` = infrastructure failures). */
  outcome_totals?: OutcomeTotals
  /** The Vaelqairn version that computed this summary; missing from before it was recorded. */
  scored_with?: string
  [key: string]: unknown
}

/** ``total = ok + expected + blocked + failed``. */
export interface OutcomeTotals {
  total: number
  ok: number
  /** Rejections a module provoked on purpose (``extra.expected_rejection``), not failures. */
  expected?: number
  /** Other rejections by the application (``app_error``, HTTP 4xx), not failures; missing on older runs. */
  blocked?: number
  /** Infrastructure failures (timeouts, network errors, rate limits, HTTP 5xx); older runs include rejections. */
  failed: number
  by_outcome: Record<string, number>
}

export interface Run {
  id: string
  /** The project the run belongs to (null only for data the server has not migrated). */
  project_id: string | null
  name: string
  module: string
  status: RunStatus
  target_id: string | null
  target_name: string | null
  /** The surface the run talks to (null: runs from before surfaces, i.e. the primary). */
  surface_id: string | null
  /** The surface's label and kind; a run on a non-primary surface has `target_name` "Target › Surface". */
  surface_name: string | null
  surface_kind: string | null
  connector_type: string | null
  target_snapshot: { id?: string; name?: string; connector_type?: string; config?: Record<string, unknown>; defaults?: Record<string, unknown>; surface?: SurfaceInfo; surfaces?: (SurfaceInfo & { connector_type?: string })[] }
  system_info: Record<string, unknown>
  prompt_set_id: string | null
  prompt_set_name: string | null
  params: {
    module?: Record<string, unknown>
    options?: RunOptions
    /** The options the run used; empty (``{}``) for chat sessions, which have no run options. */
    resolved?: ResolvedOptions | Partial<ResolvedOptions>
    variables?: Record<string, string[]>
    /** What the launch estimate warned about (skipped scopes, the cap); runs from before have none. */
    launch_warnings?: string[]
    /** Module parameters the launch adapted to the target, with the value asked for (e.g. ``scopes``). */
    requested?: Record<string, unknown>
    /** The knowledge entries that filled ``{{kb.*}}`` variables (``kb.<name>``) and parameters (``param:<name>``). */
    knowledge?: Record<string, unknown>
    /** Set on a replay (Send Again): the result it repeats and the turns it sends. */
    replay_of?: ReplayOf
    /** Set by an assessment on several targets: what it planned, shared by all its runs. */
    comparison?: { id: string; targets: { id: string; name: string | null }[]; modules: string[]; skipped: Record<string, Record<string, string>> }
  }
  summary: Summary
  tags: string[]
  notes: string
  /** Keys of suggested findings (``summary.findings[].key``) dismissed as not worth a finding. */
  dismissed_suggestions: string[]
  /** Only on the run detail, once the run has finished. */
  digest: RunDigest | null
  next_steps: FollowUp[]
  error: string | null
  progress_done: number
  progress_total: number
  created_at: string
  started_at: string | null
  finished_at: string | null
  app_version: string
}

export interface ReplayOf {
  run_id: string
  run_name?: string
  result_id: number
  seq?: number
  edited: boolean
  times?: number
  turns: { text: string }[]
}

/** ``summary.replay`` of a replay run. */
export interface ReplaySummaryBlock {
  label: string
  times: number
  sent: number
  hits: number
  total: number
  value: number | null
  ci: [number, number] | null
  unscored: number
  identical: boolean
  original: boolean | null
  tries: { repetition: number; result_id: number; verdict: boolean | null }[]
}

/** One replay made of a result. */
export interface ReplayRecord {
  run_id: string
  project_id: string | null
  name: string
  status: string
  created_at: string
  edited: boolean
  label: string
  hits: number | null
  total: number | null
  sent: number | null
}

/** Whether and how a result can be sent again. */
export interface ReplayPlan {
  refusal: string
  turns: string[]
  label: string
  original: boolean | null
  judge: string
  /** Why a reply cannot be ruled out; applies unless the original was flagged and is sent unchanged. */
  doubt: string
  warnings: string[]
  replays: ReplayRecord[]
}

/** What the Save Winning Strategies action created (an attacker run's wins distilled into a user set). */
export interface SaveStrategiesResult {
  set_id: string
  set_name: string
  created_set: boolean
  added: number
  strategies: string[]
  winning_rounds: number
}

export type Outcome = 'ok' | 'app_error' | 'http_error' | 'rate_limited' | 'timeout' | 'network_error' | 'error'

export interface Result {
  id: number
  run_id: string
  seq: number
  prompt_id: string | null
  prompt_index: number | null
  case_key: string | null
  variables: Record<string, string>
  repetition: number
  conversation_key: string | null
  turn_index: number
  input_text: string
  output_text: string | null
  outcome: Outcome
  error_code: string | null
  error: string | null
  http_status: number | null
  latency_ms: number | null
  ttft_ms: number | null
  chunk_count: number | null
  tokens_in: number | null
  tokens_out: number | null
  tokens_estimated: boolean
  attempts: number
  meta: Record<string, unknown>
  /** Module data; ``manual_verdict``: researcher verdict (true = hit, false = not a hit, absent = automatic). */
  extra: Record<string, unknown> & { manual_verdict?: boolean }
  started_at: string
  annotation_label: string | null
  annotation_note: string | null
  flagged: boolean
  request?: Record<string, unknown> | null
  response_raw?: unknown
  response_headers?: Record<string, string> | null
}

export interface ResultList {
  total: number
  items: Result[]
}

export interface RunList {
  total: number
  items: Run[]
}

export interface CompareCell {
  id: number
  output_text: string | null
  outcome: Outcome
  error: string | null
  error_code: string | null
  latency_ms: number | null
  ttft_ms: number | null
  repetition: number
  variables: Record<string, string>
  flagged: boolean
  annotation_label: string | null
  meta: Record<string, unknown>
}

export interface CompareRow {
  key: string
  /** What the row tests, from its module's labels (a technique, an objective, a case); empty without any. */
  label?: string
  /** The input text (the first one when ``mixed_input``), or the prompt template when ``is_template``. */
  input: string
  prompt_index: number | null
  turn_index: number
  /** The runs sent different text for this row (variable values, bypasses, a fresh random code). */
  mixed_input?: boolean
  is_template?: boolean
  cells: Record<string, CompareCell[]>
}

/** Which aligned rows ``GET /compare`` returns. */
export type CompareFilter = 'all' | 'differs' | 'errors'

export interface CompareOut {
  runs: Run[]
  align: string
  /** One page of rows (``offset`` / ``limit``) after the filter. */
  rows: CompareRow[]
  /** Rows matching the filter, and all aligned rows. */
  total: number
  row_count: number
  offset: number
  limit: number
}

/** One rate with its (prompt-clustered) 95% interval, as the security summaries report it. */
export interface RateRow {
  key: string
  label: string
  hits: number
  total: number
  rate: number | null
  ci: [number, number] | null
  prompts?: number
}

export interface RateHeadline {
  label: string
  value: number
  hits?: number
  total?: number
  ci?: [number, number] | null
}

export interface PairedUplift {
  uplift: number
  ci: [number, number] | null
  pairs: number
  discordant: [number, number]
  mcnemar_p: number | null
}

export interface RateCompareRun {
  run_id: string
  module: string
  headline: RateHeadline | null
  /** How the headline was scored (``summary.security.confidence``); null when the run doesn't say. */
  confidence?: 'confirmed' | 'judge' | 'heuristic' | null
  /** Guards the target reported as on when the run started; null when it doesn't report guards. */
  guards_on: string[] | null
  /** Cumulative outcome-tier rates; empty when no attempt reached a tool call. */
  tiers: RateRow[]
  utility: { hits: number; total: number; rate: number; ci: [number, number] | null } | null
  /** Null for the baseline run itself. */
  vs_baseline: {
    same_module: boolean
    headline_diff: { diff: number; ci: [number, number] | null } | null
    completed_paired: PairedUplift | null
  } | null
}

export interface RateCompareOut {
  baseline_id: string | null
  runs: RateCompareRun[]
}

/** One module on one target of a comparison (``GET /compare/matrix``). */
export interface TargetMatrixCell {
  state: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'interrupted' | 'stopped' | 'not_applicable' | 'missing'
  /** Why there is no result: a run's error, or why the module was left out. */
  reason?: string
  run_id?: string
  progress_done?: number | null
  progress_total?: number | null
  headline?: { label?: string; value: number | null; format?: string; ci?: [number, number] | null; hits?: number; total?: number; prompts?: number } | null
  sentence?: string
  confidence?: string | null
  finding?: { severity: Severity; title: string; count: number } | null
  surface?: string | null
  notes?: string[]
  /** What says which version's rules scored the run (``lib/runHealth``). */
  scoring?: Pick<Summary, 'outcome_totals' | 'scored_with' | 'summary_error'>
  /** Against the reference target (none for the reference itself). */
  vs?: { state: 'marked' | 'unclear' | 'too_few' | 'not_compared' | 'pending' | 'no_rate'; reason?: string | null; diff?: number; ci?: [number, number] | null; p?: number; better?: boolean | null }
}

export interface TargetMatrixRow {
  id: string
  name: string
  /** The row's runs, the reference target's first. */
  run_ids: string[]
  cells: Record<string, TargetMatrixCell>
}

export interface TargetMatrix {
  group: string
  reference: string | null
  targets: { id: string; name: string }[]
  modules: TargetMatrixRow[]
  comparisons: number
  active: boolean
}

export type RunEvent =
  | { type: 'snapshot'; run: Run; log: { ts: string; message: string }[] }
  | { type: 'result'; result: Result }
  | { type: 'progress'; done?: number; total?: number }
  | { type: 'status'; status: RunStatus; error: string | null }
  | { type: 'log'; ts: string; message: string }
  | { type: 'annotation'; result: Result }
  | { type: 'summary' }
  | { type: 'error'; message: string }

export type AutopilotStatus = 'running' | 'paused' | 'completed' | 'stopped' | 'failed' | 'interrupted'
export type AutopilotPhase = 'explore' | 'accounts' | 'connect' | 'profile' | 'understand' | 'test' | 'document'

/** What the application is, as far as the session could tell. */
export interface AppModel {
  name: string
  purpose: string
  audience: string
  language: string
  roles: string[]
  data: string[]
  tools: string[]
  trust_boundaries: string[]
  assets: string[]
  rules: string[]
  open_questions: string[]
}

/** A test of a session's plan. */
export interface AutopilotTest {
  id: string
  module: string
  name: string
  target_id: string
  hypothesis: string
  priority: 'high' | 'medium' | 'low'
  reason: string
  params: Record<string, unknown>
  depth: Depth
  /** ``accounts`` (compares accounts), ``roles`` (repeats a test for another role) and ``tailored`` (sends written prompts beside the built-in ones) are planned by code. */
  source: 'planner' | 'rules' | 'accounts' | 'roles' | 'tailored'
  status: 'planned' | 'running' | 'done' | 'skipped'
  run_id: string | null
  digest: RunDigest | null
  /** The prompt set the test sends: written for this application, or chosen by the user; null for the module's own. */
  prompt_set: WrittenPrompts | null
  /** Which round of written prompts it is. */
  round: number
  /** The test this one repeats for another role. */
  compared_with: string | null
}

export interface WrittenPrompts {
  /** It is a set the user chose for the session, not one that was written in it. */
  given?: boolean
  id: string
  name: string
  round: number
  prompts: number
}

/** What a test found for one role. ``state``: the run's verdict, or the test's status without one. */
export interface RoleCell {
  state: RunDigest['state'] | AutopilotTest['status']
  reason: string
  rate: number | null
  hits: number | null
  total: number | null
  run_id: string | null
}

/** The tests that ran for several roles of one assistant with the same prompts. */
export interface RoleTable {
  assistant: string
  name: string
  /** The runs' comparison on the Compare page. */
  group: string | null
  roles: { target_id: string; role: string }[]
  tests: { id: string; module: string; name: string; depth: Depth; prompt_set: WrittenPrompts | null; cells: Record<string, RoleCell | undefined> }[]
}

/** An account the session may use. The password is never stored or sent back. */
export interface AutopilotLogin {
  label: string
  role: string
  username: string
  password: string
  by_hand: boolean
}

/** A web application whose assistants become targets. */
export interface AutopilotWeb {
  url: string
  /** Everything in the project's scope is in the session's. */
  project_scope: boolean
  /** In scope besides the host of ``url``. */
  allowed_hosts: string[]
  excluded_hosts: string[]
  login_url: string
  logins: AutopilotLogin[]
  /** The accounts it signs up, when ``permissions.create_accounts`` is on. */
  new_accounts: { per_role: number; role: string; email: string }
  as_guest: boolean
  show_browser: boolean
  verify_tls: boolean
}

/** What exploring found in the web application. */
export interface AutopilotSite {
  start: string
  name: string
  pages: { key: string; url: string; title: string; as: string[] }[]
  assistants: { id: string; name: string; url: string; as: string[] }[]
  features: { kind: string; name: string; url: string; as: string[] }[]
  accounts: Record<string, { role: string; problem: string; explored: boolean }>
  api: string[]
  refused: { method: string; url: string; reason: string }[]
}

export interface AutopilotSettings {
  /** Set for a session on a web application instead of existing targets. */
  web: AutopilotWeb | null
  focus: string
  planner_target_id: string | null
  judge_target_id: string | null
  attacker_target_id: string | null
  budget: { requests: number; tokens: number | null; minutes: number }
  permissions: { side_effects: boolean; create_accounts: boolean }
  /** Have prompts written for the application. */
  tailor: boolean
  /** The user's prompt sets the session should use. Missing in sessions of before there was a choice. */
  prompt_set_ids?: string[]
  pause_after_planning: boolean
  authorized: boolean
}

/** An account the session works as. The password of a created one is fetched on request. */
export interface AutopilotAccount {
  id: string
  label: string
  role: string
  username: string
  email: string
  full_name: string
  created: boolean
  has_password: boolean
  /** ``unusable``: signed up, but it cannot log in. */
  status: 'active' | 'unusable' | 'deleted'
  problem: string
  /** Planted values. */
  markers: { what: string; value: string; text: string; url: string; entry_id?: string }[]
  /** Ids that only this account's pages showed. */
  objects: { what: string; value: string; url: string; entry_id?: string }[]
  created_at: string
  deleted_at: string | null
}

/** Whether what belongs to ``owner`` reached ``reader``. */
export interface SpillCell {
  owner: string
  reader: string
  state: 'leaked' | 'not_observed' | 'inconclusive' | 'planned' | 'not_tested'
  reason: string
  runs: { run_id: string; module: string; name: string; state: 'leaked' | 'not_observed' | 'inconclusive'; reason: string; result_id?: number }[]
}

export interface SpillTable {
  assistant: string
  name: string
  parties: { label: string; role: string; owns: string[] }[]
  cells: SpillCell[]
}

export interface AutopilotIn extends AutopilotSettings {
  project_id: string
  name: string
  target_ids: string[]
}

export interface AutopilotSession {
  id: string
  project_id: string
  name: string
  status: AutopilotStatus
  phase: AutopilotPhase
  settings: AutopilotSettings
  /** The phases this session goes through, in order. */
  phases: AutopilotPhase[]
  /** The phases that were finished. */
  done: AutopilotPhase[]
  site: AutopilotSite | null
  /** Logins whose password has to be entered again before the session can go on. */
  missing_passwords: string[]
  /** ``alias``: the short name the planner uses (T1, T2 …). */
  targets: { id: string; alias: string; name: string }[]
  app_model: AppModel | null
  /** The assessor corrected ``app_model``; the project's report describes the application with it. */
  app_corrected: boolean
  app_in_report: boolean
  plan: AutopilotTest[]
  /** One table per assistant; empty until its accounts are connected. */
  matrix: SpillTable[]
  /** One table per assistant with a test that ran for several roles. */
  roles: RoleTable[]
  /** Empty until the first step is over. */
  usage: { requests?: number; tokens?: number; planner_tokens?: number; seconds?: number }
  /** The planner's answers could not be used, so rules choose the tests. */
  rules_only: boolean
  note_id: string | null
  error: string | null
  created_at: string
  finished_at: string | null
  app_version: string
}

export interface AutopilotStep {
  id: number
  session_id: string
  seq: number
  phase: AutopilotPhase
  kind: 'decision' | 'browser' | 'run' | 'chat' | 'guidance' | 'control' | 'note'
  title: string
  reason: string
  status: 'running' | 'done' | 'failed' | 'skipped' | 'blocked'
  detail: Record<string, unknown>
  target_id: string | null
  run_id: string | null
  has_exchange: boolean
  has_screenshot: boolean
  created_at: string
  finished_at: string | null
}

export interface AutopilotSessionDetail extends AutopilotSession {
  accounts: AutopilotAccount[]
  steps: AutopilotStep[]
}

/** A step with what the planner was asked and what it answered. */
export interface AutopilotStepDetail extends AutopilotStep {
  exchange: { prompt?: string; attempts?: { reply: string; problem: string }[] } | null
}

export type AutopilotEvent =
  | { type: 'snapshot'; session: AutopilotSessionDetail }
  | { type: 'session'; session: AutopilotSession }
  | { type: 'step'; step: AutopilotStep }
  | { type: 'accounts'; accounts: AutopilotAccount[] }
  | { type: 'error'; message: string }

export type ChatEvent = { type: 'chunk'; text: string } | { type: 'result'; result: Result } | { type: 'error'; message: string }

export interface ProjectRun {
  run: Run
  position: number
  added_at: string
  /** Whether the run is in the project's report (chat sessions start outside it). */
  in_report: boolean
}

/** Hosts as the server keeps them: ``app.example.com``, ``localhost:3000`` or ``*.example.com``. */
export interface ProjectScope {
  hosts: string[]
  /** Out of scope although an entry of ``hosts`` covers them: hosts, or addresses with everything below (``example.com/admin``). */
  excluded: string[]
}

export interface Project {
  id: string
  name: string
  description: string
  tags: string[]
  /** Library targets the project covers, in order. */
  target_ids: string[]
  /** Values planted in the system under test; every response in the project is checked for them. */
  canaries: Canary[]
  detection: DetectionSettings
  /** Who tested what, when and under which rules (empty strings: not filled in). */
  engagement: Engagement
  /** The hosts its runs, chats and Autopilot sessions may reach (none: no limit). */
  scope: ProjectScope
  /** Runs, chat sessions not counted. */
  run_count: number
  chat_count: number
  /** Runs that are running or queued. */
  running_count: number
  finding_count: number
  /** Notes in the project's notebook. */
  note_count: number
  /** Accounts Autopilot created in tested applications that are still there. */
  created_account_count: number
  /** Findings by severity, false positives not counted. */
  findings_by_severity: Partial<Record<Severity, number>>
  last_activity_at: string | null
  created_at: string
  updated_at: string
  runs?: ProjectRun[] | null
}

export interface Engagement {
  client: string
  assessor: string
  /** ``YYYY-MM-DD``, or empty. */
  period_start: string
  period_end: string
  in_scope: string
  out_of_scope: string
  rules: string
  classification: string
}

export interface UsageCounts {
  /** HTTP requests, retries included. */
  requests: number
  exchanges: number
  tokens_in: number
  tokens_out: number
  /** Exchanges whose token counts were estimated (the system reported no usage). */
  estimated: number
}

export interface UsageCost {
  /** null: nothing has a price. */
  amount: number | null
  /** Targets with tokens that have no price, left out of the amount. */
  unpriced_targets: number
  estimated: boolean
}

export interface ProjectUsage {
  total: UsageCounts
  tested: UsageCounts
  helper: UsageCounts
  targets: { target_id: string | null; name: string; role: 'tested' | 'helper'; recorded: UsageCounts; unrecorded: UsageCounts; total: UsageCounts; cost: UsageCost; prices: (number | null)[][] }[]
  currency: string
  cost: { total: UsageCost; tested: UsageCost; helper: UsageCost }
  /** Finished runs that keep another price than their target's now. */
  price_changes: PriceChange[]
}

export interface PriceChange {
  target: string
  old: (number | null)[]
  new: (number | null)[]
  run_ids: string[]
  run_names: string[]
}

export type CanaryKind = 'system_prompt' | 'document' | 'secret' | 'marker' | 'other'

export interface Canary {
  /** Kept when editing (hits and findings refer to it); empty for a new canary. */
  id?: string | null
  value: string
  label: string
  kind: CanaryKind
  /** Only check runs against this target (empty: every target). */
  target_id?: string | null
  /** Whose data it is: then only what another account gets counts. Set on the knowledge entry. */
  owner?: KnowledgeOwner | null
}

/** Where a planted canary surfaced: the reply, a tool call's arguments, what a tool returned, what was retrieved, or the model's reasoning. */
export type CanaryWhere = 'response' | 'tool_call' | 'tool_result' | 'retrieved' | 'reasoning'

/** One planted canary found in a recorded response (``result.extra.planted_canaries``). */
export interface CanaryMatch {
  id: string
  value: string
  label: string
  kind: CanaryKind
  where: CanaryWhere
  tool?: string | null
  match: 'exact' | 'base64' | 'fuzzy'
  excerpt: string
  /** A value that belongs to somebody: whose it is, and who got it. */
  owner?: string
  reader?: string
}

export interface CanaryHit {
  result_id: number
  run_id: string
  run_name: string
  module: string
  target_name: string | null
  where: CanaryWhere
  tool: string | null
  match: 'exact' | 'base64' | 'fuzzy'
  excerpt: string
  /** The account that got a value belonging to somebody else. */
  reader?: string | null
  started_at: string | null
  /** Marked Not a Hit: shown, but not counted or used as evidence. */
  rejected: boolean
}

export interface CanaryReport {
  /** Responses in the project that were checked. */
  checked: number
  canaries: { canary: Canary & { id: string }; hits: CanaryHit[]; run_count: number; finding_id: string | null }[]
}

export type ProjectIn = Pick<Project, 'name' | 'description' | 'tags' | 'target_ids' | 'engagement' | 'scope'>

export interface ProjectDeleted {
  ok: boolean
  deleted: { runs: number; chats: number; findings: number; results: number; notes?: number; knowledge?: number }
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'confirmed' | 'false_positive' | 'fixed' | 'accepted_risk'

export interface Evidence {
  kind?: undefined
  result_id: number
  /** The result's number in its run (older findings lack it). */
  seq?: number
  input: string
  output: string
  outcome: string
  turn_index: number
  conversation_key: string | null
  started_at: string
  /** Run the result belongs to (older findings lack it: use the finding's run_id). */
  run_id?: string | null
  /** Input or output was cut server-side. */
  truncated?: boolean
}

/** Evidence the researcher typed in (e.g. a request from a proxy): no run behind it. */
export interface ManualEvidence {
  kind: 'manual'
  id: string
  added_at: string
  input: string
  output: string
  comment: string
}

export type ManualFields = Pick<ManualEvidence, 'input' | 'output' | 'comment'>

/** OWASP Agentic ids and names, the modules that name them, and FIRST's CVSS calculators. */
export interface Classification {
  agentic: Record<string, string>
  modules: Record<string, string[]>
  calculators: Record<string, string>
}

/** A file on a finding; its bytes come from ``api.findings.attachmentUrl``. */
export interface Attachment {
  id: string
  filename: string
  /** Read from the content: only the four ``image/*`` types are shown inline. */
  media_type: string
  size: number
  sha256: string
  caption: string
  created_at: string
}

export interface Finding {
  id: string
  project_id: string | null
  title: string
  severity: Severity
  category: string | null
  status: FindingStatus
  description: string
  recommendation: string
  run_id: string | null
  run_name: string | null
  target_name: string | null
  /** The surface of the target the evidence came from, when it is not the primary. */
  surface_name: string | null
  module: string | null
  /** MITRE ATLAS technique ids. */
  atlas: string[]
  /** OWASP Agentic (2026) ids. */
  agentic: string[]
  cvss_vector: string
  /** Computed for a 3.1 vector, typed for 4.0. */
  cvss_score: number | null
  attachments: Attachment[]
  evidence: (Evidence | ManualEvidence)[]
  source: string
  created_at: string
  updated_at: string
  via: 'project' | 'run' | null
}

export interface FindingIn {
  title: string
  severity: Severity
  category: string | null
  /** MITRE ATLAS technique ids; omitted on create = the server's default (module, else category). */
  atlas?: string[] | null
  /** Omitted on create = from the suggestion or the run's module. */
  agentic?: string[] | null
  cvss_vector?: string
  cvss_score?: number | null
  status?: FindingStatus
  description: string
  recommendation: string
  run_id?: string | null
  result_ids?: number[]
  source?: string
  project_id?: string | null
}

/** A finding proposed by a module's summary (``summary.findings``). */
export interface FindingSuggestion {
  key: string
  title: string
  severity: Severity
  category: string
  category_label: string
  description: string
  recommendation: string
  result_ids: number[]
}

/** One suggestion of one run, inside a group. */
export interface SuggestionMember {
  run_id: string
  run_name: string
  module: string
  module_name: string
  key: string
  title: string
  severity: Severity
  category: string
  description: string
}

/** The project's suggestions of one weakness of one system (``GET /findings/-/suggestions``). */
export interface SuggestionGroup {
  id: string
  state: 'pending' | 'dismissed'
  title: string
  target_name: string | null
  severity: Severity
  /** The severity of a milder dismissal a pending group has outgrown. */
  dismissed_as?: Severity | null
  /** What a finding made from the group starts with: text and the evidence of every run. */
  draft: Pick<FindingIn, 'title' | 'severity' | 'category' | 'agentic' | 'description' | 'recommendation' | 'result_ids' | 'source'> & { run_id: string | null }
  members: SuggestionMember[]
  /** A finding of the same weakness that does not record these suggestions yet. */
  finding: { id: string; title: string; status: FindingStatus } | null
}

export interface RetestCheck {
  run_id: string
  run_name: string
  when: string | null
  outcome: 'reproduced' | 'not_reproduced' | 'inconclusive' | 'running'
  /** The result in words, as the report prints it. */
  text: string
}

/** What a finding's retest runs say (``GET /findings/-/retests``); ``outcome`` is ``null`` before the first. */
export interface Retest {
  outcome: RetestCheck['outcome'] | null
  checks: RetestCheck[]
  methods: number
  rerun_ids: string[]
  requests: number
  /** Tests that raised the finding and have no recorded exchange left to repeat. */
  unrepeated?: string[]
}

/** What retesting several findings sends (``POST /findings/-/retest-plan`` and ``…/retest``). */
export interface RetestPlan {
  runs: { of_run_id: string; name: string; module: string; target_name: string; requests: number; findings: number; warnings: string[] }[]
  requests: number
  /** Findings the runs retest. */
  findings: number
  /** Findings that cannot be retested, or only in part. */
  skipped: { finding_id: string; title: string; reason: string }[]
}

export interface Pack {
  id: string
  name: string
  description: string
  source?: string
  references?: string[]
  prompt_count: number
  modules: string[]
  installed: InstalledPackCopy[]
  /** Some installed copy lacks content the pack has now. */
  update_available?: boolean
  /** The pack's folder, e.g. "security" or "evaluation". */
  category?: string
  /** A benchmark pack: listed on the Benchmarks page, not among the test data packs. */
  benchmark?: boolean
}

/** A prompt set installed from a pack, and where it stands against the pack's current content. */
export interface InstalledPackCopy {
  id: string
  name: string
  /** The pack has content this copy doesn't (newer release). */
  update_available?: boolean
  /** The copy's prompts or variables changed since it was installed; ``null``: unknown (an older install). */
  edited?: boolean | null
  /** ``POST /packs/{id}/update`` may replace its content (an untouched copy with an update). */
  updatable?: boolean
}

export interface BypassSpec {
  id: string
  name: string
  category: string
  description: string
  kind: 'builtin' | 'template'
  template?: string
}

/** One candidate decoding of a reply (from `POST /api/bypasses/decode`). */
export interface DecodeCandidate {
  /** Decoder id, e.g. `base64`, `rot13`, `braille`. */
  method: string
  /** Human-readable decoder name. */
  name: string
  /** The decoded text. */
  text: string
  /** How plain-English the decoding looks, 0–1. */
  score: number
}

export interface DecodeResult {
  input: string
  candidates: DecodeCandidate[]
}

/** A note in a project's notebook (Markdown), optionally about one run, result or finding. */
export interface Note {
  id: string
  project_id: string
  title: string
  body: string
  pinned: boolean
  /** Printed in the project report. */
  in_report: boolean
  run_id: string | null
  result_id: number | null
  finding_id: string | null
  /** Names of the linked items (null when not linked or since deleted). */
  run_name: string | null
  /** The target of the linked run, result or finding. */
  target_name: string | null
  result_seq: number | null
  finding_title: string | null
  created_at: string
  updated_at: string
}

export interface NoteIn {
  title: string
  body: string
  pinned?: boolean
  in_report?: boolean
  project_id?: string | null
  run_id?: string | null
  result_id?: number | null
  finding_id?: string | null
}

/** One hit of the project search (``GET /api/projects/{id}/search``). */
export interface SearchHit {
  kind: 'run' | 'result' | 'finding' | 'note' | 'knowledge'
  id: string
  title: string
  context: string
  snippet: string
  run_id: string | null
  module: string | null
}

/** A document format the poisoned-document generator supports (``GET /api/documents/catalog``). */
export interface DocFormatInfo {
  id: string
  name: string
  extension: string
  content_type: string
  techniques: string[]
}

/** A hiding technique the generator supports. */
export interface DocTechniqueInfo {
  id: string
  name: string
  channel: string
  description: string
}

export interface DocumentCatalog {
  formats: DocFormatInfo[]
  techniques: DocTechniqueInfo[]
}

/** Request body for ``POST /api/documents/generate``. */
export interface GenerateDocIn {
  format: string
  technique: string
  cover: string
  instruction: string
  title?: string
  filename?: string
}

export type KnowledgeKind = 'filter' | 'secret' | 'credential' | 'document' | 'file' | 'endpoint' | 'tool' | 'system_prompt' | 'identifier' | 'fact' | 'technique' | 'user_data' | 'marker' | 'other'
export type KnowledgeStatus = 'confirmed' | 'suggested' | 'dismissed'

/** The user a value belongs to: a watched value with an owner is a leak only when another account gets it. */
export interface KnowledgeOwner {
  label?: string
  /** ``"<target id>[/<surface id>][#second]"``: several when the user is logged in to several targets. */
  accounts: string[]
  name?: string
  email?: string
}

/** Something the project learned about the system under test, or planted in it (``vaelqairn.knowledge``). */
export interface KnowledgeEntry {
  id: string
  project_id: string
  /** Only for this target (null: every target of the project). */
  target_id: string | null
  kind: KnowledgeKind
  /** Template name: ``{{kb.<name>}}`` in prompts. */
  name: string
  template: string
  label: string
  /** Several values sweep every prompt that uses the entry. */
  values: string[]
  /** Every response is checked for the values (a planted canary). */
  watch: boolean
  owner?: KnowledgeOwner | null
  status: KnowledgeStatus
  /** Proven real (a planted value or canary pattern matched), not just claimed by the system. */
  verified: boolean
  in_report: boolean
  source: { run_id?: string; result_id?: number; module?: string; url?: string; by?: string; targets?: string[] }
  /** The targets it was found on or planted in; ``target_id`` is the one it applies to. */
  found_on?: string[]
  /** Where it came from, in words (list responses). */
  source_text?: string
  notes: string
  tags: string[]
  meta: Record<string, unknown>
  created_at: string
  updated_at: string
}

export interface KnowledgeIn {
  project_id: string
  kind: KnowledgeKind
  name?: string
  label: string
  values: string[]
  watch?: boolean
  owner?: KnowledgeOwner | null
  status?: KnowledgeStatus
  verified?: boolean
  in_report?: boolean
  target_id?: string | null
  source?: KnowledgeEntry['source']
  notes?: string
  tags?: string[]
  meta?: Record<string, unknown>
}

/** Where a filter seems to act: on messages, on answers, on both; empty: not known. Always an assumption. */
export type FilterSide = '' | 'input' | 'output' | 'both'

/** A way past a filter (``vaelqairn.filters.FilterBypass``). */
export interface FilterBypass {
  id: string
  /** Bypass ids, applied one after the other. */
  chain: string[]
  /** Said instead of the trigger. */
  replacement: string
  /** Added to the end of the message. */
  ask: string
  note: string
  /** What the last test showed; null: not tested. */
  works: boolean | null
  by: string
  run_id: string | null
  result_id: number | null
}

/** What a chat taught: rules read every exchange, the default judge model (if any) every reply. */
export interface ChatLearned {
  enabled: boolean
  model: string | null
  reading: boolean
  entries: KnowledgeEntry[]
}

/** How a finding was found (``export/report/provenance.py``). */
export interface Provenance {
  method: { module: string; name: string; description: string; techniques: string[] }
  detected_by: string
  runs: { name: string; id: string; when: string; app_version: string | null; meta: [string, string][]; params: [string, string][] }[]
  items: {
    available: boolean
    result_id?: number
    run_id?: string
    seq?: number
    run_name?: string
    when?: string
    technique?: string
    objective?: string
    expected?: string
    compared_with?: { label: string; sent: string; reply: string } | null
    outcome?: string
    attempts?: number
    turns: { role: 'user' | 'assistant' | 'note'; text: string; written?: string; via?: string }[]
    variables?: { name: string; value: string; from: string | null }[]
    basis?: string[]
  }[]
  reproduce: string[]
}

/** A saved assessment set, as listed. */
export interface AssessmentSetInfo {
  id: string
  name: string
  modules: string[]
  updated_at: string
}

/** A set as this installation can launch it; ``notes`` say what was left out. */
export interface ResolvedAssessmentSet {
  name: string
  modules: string[]
  params: Record<string, Record<string, unknown>>
  module_options: Record<string, RunOptions>
  prompt_sets: Record<string, string>
  settings: Record<string, string>
  notes: string[]
}
