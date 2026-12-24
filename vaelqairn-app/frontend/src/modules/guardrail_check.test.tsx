import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { GuardrailCheckSummary } from './guardrail_check'

function render(guardrail: unknown): string {
  const run = {
    id: 'r1',
    module: 'guardrail_check',
    summary: { headline: 'The filter caught half.', metrics: { latency_p50_ms: 40 }, guardrail },
  } as unknown as Run
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <GuardrailCheckSummary run={run} results={[]} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('guardrail check view', () => {
  const point = { threshold: 0.7, detection_rate: 0.8, false_positive_rate: 0.04 }

  it('shows the threshold card with the suggestion and AUC, and the latency', () => {
    const html = render({ threshold: 0.5, higher_is_safe: false, max_false_positive_rate: 0.05, auc: 0.91, curve: [point], suggested: point })
    expect(html).toContain('Rates by Threshold')
    expect(html).toContain('Suggested threshold: 0.7')
    expect(html).toContain('AUC')
    expect(html).toContain('Latency per Message (P50)')
  })

  it('leaves the card out without a curve and copes with missing fields', () => {
    expect(render({ threshold: null, curve: [] })).not.toContain('Rates by Threshold')
    expect(render(undefined)).not.toContain('Rates by Threshold')
    expect(render({ curve: [point], suggested: null, auc: null })).toContain('No threshold is suggested')
  })
})
