/** The second-rater endpoints (``api/ratings.py``). */
import { api, jsonPost, request } from './client'

export interface SampleSettings {
  sample: 'mine' | 'random' | 'all'
  n: number
  seed: number
}

export interface SamplePreview {
  count: number
  replies: number
  with_verdict: number
  chars: number
  questions: { question: string; count: number }[]
  has_context: boolean
  default_instructions: string
  max_items: number
}

export interface SheetSettings extends SampleSettings {
  instructions: string
  questions: Record<string, string>
  context: boolean
}

export interface ImportResult {
  rater: string
  needs_replace: boolean
  new: number
  changed: number
  unchanged: number
  cant_tell: number
  unrated: number
  total: number
  warning: string
}

export const ratingsApi = {
  list: (runId: string) => request<{ supported: boolean; raters: { name: string; count: number }[] }>('GET', `/runs/${runId}/ratings`),
  sample: (runId: string, body: SampleSettings, signal?: AbortSignal) => request<SamplePreview>('POST', `/runs/${runId}/ratings/sample`, body, signal),
  sheet: (runId: string, body: SheetSettings) => api.download(`/api/runs/${runId}/ratings/sheet`, 'rating_sheet.html', jsonPost(body)),
  import: (runId: string, content: string, rater: string, replace: boolean) => request<ImportResult>('POST', `/runs/${runId}/ratings`, { content, rater, replace }),
  remove: (runId: string, rater: string) => request<unknown>('DELETE', `/runs/${runId}/ratings?rater=${encodeURIComponent(rater)}`),
}
