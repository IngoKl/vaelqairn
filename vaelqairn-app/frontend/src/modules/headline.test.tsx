import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { FC } from 'react'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { FeedbackProvider } from '../components/ui'
import { BatchSummary } from './batch'
import type { ModuleViewProps } from './common'
import { ConversationSummary } from './conversation'
import { FingerprintSummary } from './fingerprint'
import { LimitsSummary } from './limits'
import { PerformanceBenchmarkSummary } from './performance_benchmark'

const HEADLINE = 'Every prompt got a reply.'

function render(View: FC<ModuleViewProps>, summary: Record<string, unknown>): string {
  // A cast, so fields added to Run later need no change here.
  const run = { id: 'r1', module: 'batch', status: 'completed', summary } as unknown as Run
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <FeedbackProvider>
        <MemoryRouter>
          <View run={run} results={[]} />
        </MemoryRouter>
      </FeedbackProvider>
    </QueryClientProvider>,
  )
}

describe('custom summary views', () => {
  const views: [string, FC<ModuleViewProps>][] = [
    ['batch', BatchSummary],
    ['conversation', ConversationSummary],
    ['performance_benchmark', PerformanceBenchmarkSummary],
    ['limits', LimitsSummary],
    ['fingerprint', FingerprintSummary],
  ]

  it.each(views)('%s shows summary.headline first', (_name, View) => {
    const html = render(View, { headline: HEADLINE, metrics: { requests: 3 } })
    expect(html).toContain(HEADLINE)
    // The sentence comes before the metric tiles.
    const tile = html.indexOf('Requests')
    expect(tile === -1 || html.indexOf(HEADLINE) < tile).toBe(true)
  })

  it.each(views)('%s shows no empty headline', (_name, View) => {
    expect(render(View, { headline: '  ' })).not.toContain('font-semibold break-words')
  })
})
