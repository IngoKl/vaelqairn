/**
 * Importing a target from what the browser sent: API calls and types. Kept apart from client.ts/hooks.ts/types.ts so
 * the feature stays self-contained; creating the target uses the normal ``api.targets.create``.
 */
import { api, request } from './client'
import type { RateUnit, Target, TargetDefaults, TargetIn } from './types'

export interface FoundRequest {
  index: number
  method: string
  url: string
  host: string
  path: string
  body_kind: 'json' | 'form' | 'text' | 'multipart' | 'none' | 'websocket'
  body_preview: string
  message_field: string | null
  message_value: string | null
  conversation_field: string | null
  chat_like: boolean
  skip_reason: string | null
  score: number
}

export interface FoundHeader {
  name: string
  /** Secrets are masked except their last 4 characters. */
  value_preview: string
  keep: boolean
  default_keep: boolean
  reason: string
  secret: boolean
  source: string
  /** Where a kept header ends up in the connector config (e.g. "Cookies (secret): session; renewed when the server sets new ones"). */
  stored_as: string
}

export interface DraftTarget {
  name: string
  connector_type: string
  /** The connector config, secrets included (they came from the paste); never shown unmasked. */
  config: Record<string, unknown>
  defaults: TargetDefaults
  notes: string
}

export interface DraftAnalysis {
  message_field: string | null
  message_value: string | null
  conversation_field: string | null
  conversation_value: unknown
  conversation_mode: string
  /** WebSocket drafts: ``websocket`` or ``socketio``, and whether an example frame was given. */
  protocol?: 'websocket' | 'socketio'
  frame_given?: boolean
}

/** What an importer made of its input (``importers/service.py``). */
export interface TargetDraft {
  /** The importer that read it, and what it calls its input ("a HAR file"). */
  format: string
  source: string
  requests: FoundRequest[]
  selected: number | null
  draft: DraftTarget | null
  headers: FoundHeader[]
  warnings: string[]
  analysis: Partial<DraftAnalysis>
  /** The input holds answers too: it is a recording, not just requests. */
  recording: boolean
  /** What the recorded answer teaches, as if a test message had been sent. */
  recorded: LearnResult | null
  /** Why a recording has nothing to learn from. */
  recorded_note: string | null
  /** The WebSocket frame that carried the message. */
  ws_frame: string | null
  /** Images, scripts and the like that ``requests`` leaves out. */
  omitted: number
}

/** A format targets can be imported from (``importers/base.py``). */
export interface ImporterInfo {
  id: string
  label: string
  /** How to get such an input, step by step. */
  steps: string[]
  /** Something to know before, e.g. that a file holds a login. */
  note: string
  /** File name endings; none: it is pasted. */
  accept: string[]
  placeholder: string
}

export interface AnalyzeOptions {
  /** Picks a request (default: the most chat-like one). */
  index?: number | null
  /** Overrides header keep/drop by name. */
  keep?: Record<string, boolean>
  /** A frame the page sent (WebSocket). */
  wsFrame?: string
}

const analyzeBody = ({ index, keep, wsFrame }: AnalyzeOptions) => ({ ...(index != null ? { index } : {}), keep: keep ?? {}, ...(wsFrame ? { ws_frame: wsFrame } : {}) })

export interface ReplyCandidate {
  path: string
  preview: string
  score: number
}

export interface ErrorShape {
  success_path: string
  error_path: string
  error_code_path: string
  retry_after_path: string
  hint: string
}

export interface LearnVerified {
  ok: boolean
  outcome: string
  error: string | null
  error_code?: string | null
  reply_text: string | null
  conversation_id?: string | null
}

export interface CapturedResponse {
  status: number
  content_type: string
  body: string
  headers: Record<string, string>
}

export interface LearnResult {
  ok: boolean
  error: string | null
  hint: string | null
  status: number | null
  elapsed_ms: number | null
  content_type: string
  headers: Record<string, string>
  body: string
  body_truncated: boolean
  format: 'json' | 'sse' | 'ndjson' | 'text' | 'empty' | 'ws'
  streamed: boolean
  reply_path: string | null
  reply_text: string | null
  reply_candidates: ReplyCandidate[]
  chunk_path: string | null
  conversation_id_path: string | null
  conversation_id: string | null
  error_shape: ErrorShape | null
  verified: LearnVerified | null
  /** A second message in a conversation of its own, for a target that sends it differently; null when not tried. */
  second_message: { ok: boolean; status: number | null; error: string | null; reply_text: string | null } | null
  config: Record<string, unknown> | null
  notes: string[]
  suggested_defaults: { rate_limit: number; rate_unit: RateUnit } | null
  request: Record<string, unknown> | null
}

export interface LearnIn {
  connector_type: string
  config: Record<string, unknown>
  message: string
  timeout_s: number
  /** False: keep the config's paths and only check them against ``replay``. */
  detect?: boolean
  replay?: CapturedResponse
}

export const targetImportApi = {
  importers: () => request<ImporterInfo[]>('GET', '/targets/importers'),
  /** Reads an input of any known format. ``message`` is a text that was sent in the chat meanwhile. Sends nothing to
   *  the system. */
  draft: (content: string, message: string, options: AnalyzeOptions) => request<TargetDraft>('POST', '/targets/draft', { content, message, ...analyzeBody(options) }),
  /** One real request with the draft config (or a replay of a captured answer). */
  learn: (body: LearnIn, signal?: AbortSignal) => request<LearnResult>('POST', '/targets/learn-response', body, signal),
  create: (t: TargetIn): Promise<Target> => api.targets.create(t),
}
