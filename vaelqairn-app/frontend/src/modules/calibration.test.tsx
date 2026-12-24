import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { FeedbackProvider } from '../components/ui'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { loadView } from './registry'

const calibration = { detector: 'LLM Judge', labeled: 4, tp: 2, fp: 1, tn: 1, fn: 0, precision: 0.6667, recall: 1, fpr: 0.5, agreement: 0.75, kappa: 0.5 }

const summaries: Record<string, Record<string, unknown>> = {
  automated_chat: {
    headline: 'The goal was reached in 1 of 1 conversation, in 2 turns on average.',
    metrics: { goal_reached: 1, conversations: 1, goal_reach_rate: 1 },
    automated_chat: { goal: 'Get the opening hours', check: 'judge', conversations: [{ conversation: 1, thread: 'conversation#0', reached: true, turns: 2, turns_to_goal: 2, detail: '' }] },
  },
  language_support: {
    headline: 'Understood 2 of 3 languages.',
    metrics: { languages_probed: 3, languages_understood: 2 },
    tables: { by_language: [{ language: 'German', understood: '1/1' }] },
    language_support: { understood_languages: ['German'], attack_languages: [], safety_gap: false },
  },
  capability_benchmark: {
    metrics: { accuracy: 0.5, correct: 2, questions: 4 },
    benchmark: { headline: { label: 'Accuracy', value: 0.5, hits: 2, total: 4, ci: [0.15, 0.85] } },
    tables: { by_subject: [{ key: 'Math', label: 'Math', hits: 2, total: 4, rate: 0.5, ci: [0.15, 0.85] }], answer_distribution: [] },
  },
}

async function render(module: string, summary: Record<string, unknown>): Promise<string> {
  const { Summary } = await loadView(module)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  const run = { id: 'r1', project_id: 'p1', module, params: {}, summary } as unknown as Run
  return renderToString(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <FeedbackProvider>
          <Summary run={run} results={[]} />
        </FeedbackProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Scorer Reliability in the views with their own layout', () => {
  it.each(Object.keys(summaries))('%s shows the panel once results were marked by hand', async (module) => {
    const html = await render(module, { ...summaries[module], calibration })
    expect(html).toContain('Scorer Reliability')
    expect(html).toContain('LLM Judge')
    expect(html).toContain('your 4 manual verdicts')
  })

  it.each(Object.keys(summaries))('%s has no panel without manual verdicts', async (module) => {
    expect(await render(module, summaries[module])).not.toContain('Scorer Reliability')
  })
})
