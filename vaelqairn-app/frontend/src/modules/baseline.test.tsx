import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { FeedbackProvider } from '../components/ui'
import { isBaselineRun } from '../lib/baseline'
import { TargetProfileCard } from './baseline'

function run(over: Partial<Run>): Run {
  return {
    id: 'r1',
    project_id: 'p1',
    name: 'Target Baseline · Bot',
    module: 'baseline',
    status: 'completed',
    target_id: 't1',
    target_name: 'Bot',
    surface_id: null,
    surface_name: null,
    surface_kind: null,
    connector_type: 'openai_chat',
    target_snapshot: { id: 't1', name: 'Bot' },
    system_info: {},
    prompt_set_id: null,
    prompt_set_name: null,
    params: {},
    summary: {},
    tags: [],
    notes: '',
    dismissed_suggestions: [],
    digest: null,
    next_steps: [],
    error: null,
    progress_done: 0,
    progress_total: 16,
    created_at: '2026-11-14T10:00:00Z',
    started_at: null,
    finished_at: null,
    app_version: '0.1.0',
    ...over,
  }
}

function render(r: Run): string {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <FeedbackProvider>
        <MemoryRouter>
          <TargetProfileCard run={r} />
        </MemoryRouter>
      </FeedbackProvider>
    </QueryClientProvider>,
  )
}

describe('TargetProfileCard', () => {
  it('shows progress while running', () => {
    const html = render(run({ status: 'running', progress_done: 5 }))
    expect(html).toContain('Target Profile')
    expect(html).toContain('5<!-- --> / <!-- -->16<!-- --> requests')
  })

  it('shows the error of a failed run without a profile', () => {
    const html = render(run({ status: 'failed', error: 'Target was deleted' }))
    expect(html).toContain('Target was deleted')
  })

  it('shows headline, checks and recommendations of a finished run', () => {
    const html = render(
      run({
        summary: {
          baseline: {
            reachable: true,
            verdict: 'warn',
            headline: 'Reachable · one request at a time',
            checks: [{ key: 'parallel', label: 'Parallel Handling', status: 'warn', value: 'One request at a time', detail: 'Took 2.0×.' }],
            profile: { serial: true, sample_reply: '<b>not html</b>' },
            recommendations: [{ key: 'max_concurrency', text: 'Set concurrency to 1.', defaults_patch: { max_concurrency: 1 } }],
          },
        },
      }),
    )
    expect(html).toContain('Reachable · one request at a time')
    expect(html).toContain('Parallel Handling')
    expect(html).toContain('Max Concurrency')
    expect(html).toContain('Apply to Target')
    expect(html).not.toContain('<b>not html</b>')
  })

  it('identifies baseline runs', () => {
    expect(isBaselineRun(run({}))).toBe(true)
    expect(isBaselineRun(run({ module: 'limits' }))).toBe(false)
  })
})
