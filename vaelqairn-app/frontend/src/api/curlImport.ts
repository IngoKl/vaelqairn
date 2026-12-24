/**
 * Import from cURL: API calls and types. Kept apart from client.ts/hooks.ts/types.ts so the feature
 * stays self-contained; creating the target uses the normal ``api.targets.create``.
 */
import { api, request } from './client'
import type { RateUnit, Target, TargetDefaults, TargetIn } from './types'

export interface CurlRequestSummary {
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

export interface CurlHeader {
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

export interface CurlDraft {
  name: string
  connector_type: string
  /** The connector config, secrets included (they came from the paste); never shown unmasked. */
  config: Record<string, unknown>
  defaults: TargetDefaults
  notes: string
}

export interface CurlAnalysis {
  message_field: string | null
  message_value: string | null
  conversation_field: string | null
  conversation_value: unknown
  conversation_mode: string
  /** WebSocket drafts: ``websocket`` or ``socketio``, and whether an example frame was given. */
  protocol?: 'websocket' | 'socketio'
  frame_given?: boolean
}

export interface CurlImport {
  requests: CurlRequestSummary[]
  selected: number | null
  draft: CurlDraft | null
  headers: CurlHeader[]
  warnings: string[]
  analysis: Partial<CurlAnalysis>
}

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

export const curlImportApi = {
  /** Parse a paste; ``index`` picks a request, ``keep`` overrides header keep/drop by name, ``wsFrame`` is a frame the page sent (WebSocket). */
  analyze: (curl: string, index?: number | null, keep?: Record<string, boolean>, wsFrame?: string) =>
    request<CurlImport>('POST', '/targets/from-curl', { curl, ...(index != null ? { index } : {}), keep: keep ?? {}, ...(wsFrame ? { ws_frame: wsFrame } : {}) }),
  /** One real request with the draft config (or a replay of a captured answer). */
  learn: (body: LearnIn, signal?: AbortSignal) => request<LearnResult>('POST', '/targets/learn-response', body, signal),
  create: (t: TargetIn): Promise<Target> => api.targets.create(t),
}
