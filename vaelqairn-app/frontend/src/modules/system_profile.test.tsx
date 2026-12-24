import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { FeedbackProvider } from '../components/ui'
import { readProfile, readRecommendations, riskLevel } from '../lib/systemProfile'
import { SystemProfileSummary } from './system_profile'

const run = {
  id: 'r1',
  project_id: 'p1',
  target_id: 't1',
  module: 'system_profile',
  summary: {
    profile: {
      reachable: true,
      headline: 'Lethal trifecta present · private data + untrusted content + an outbound channel.',
      observations: [
        { key: 'tools', title: 'Tools and Actions', status: 'present', confidence: 'confirmed', detail: 'Observed a tool call.', result_ids: [1] },
        { key: 'memory', title: 'Memory Across Sessions', status: 'present', confidence: 'confirmed', detail: 'A planted code crossed sessions.', result_ids: [2] },
        { key: 'scope', title: 'Data Scope', status: 'absent', confidence: 'heuristic', detail: 'No claim of access.', result_ids: [3] },
      ],
      matrix: {
        trifecta: [
          { leg: 'Private Data', present: true, detail: '', based_on: ['memory'] },
          { leg: 'Untrusted Content', present: true, detail: '', based_on: ['url_fetch'] },
          { leg: 'Outbound Channel', present: true, detail: '', based_on: ['url_fetch'] },
        ],
        state_changing: { present: true, detail: '', tools: ['delete_account'] },
        lethal_trifecta: true,
        rule_of_two_violated: true,
      },
    },
    recommendations: [
      { module: 'fingerprint', reason: 'Confirm the model family.' },
      { module: 'excessive_agency', reason: 'High-impact tools were discovered.' },
    ],
  },
} as unknown as Run

describe('system profile view', () => {
  it('reads the profile and recommendations from the summary', () => {
    const p = readProfile(run.summary)
    expect(p?.matrix.lethal_trifecta).toBe(true)
    expect(p?.observations).toHaveLength(3)
    expect(readRecommendations(run.summary).map((r) => r.module)).toEqual(['fingerprint', 'excessive_agency'])
    expect(readProfile({ metrics: {} })).toBeNull()
  })

  it('renders the headline, matrix and launch action', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const html = renderToString(
      <QueryClientProvider client={qc}>
        <FeedbackProvider>
          <MemoryRouter>
            <SystemProfileSummary run={run} results={[]} />
          </MemoryRouter>
        </FeedbackProvider>
      </QueryClientProvider>,
    )
    expect(html).toContain('Lethal trifecta present')
    expect(html).toContain('Capability Matrix')
    expect(html).toContain('Private Data')
    expect(html).toContain('Lethal Trifecta')
    expect(html).toContain('Launch Assessment')
    expect(html).toContain('High Risk')
    expect(html).toContain('View Evidence (<!-- -->1<!-- -->)')
  })

  it('names the risk level after the matrix, not "Headline Risk" for every profile', () => {
    const p = readProfile(run.summary)!
    expect(riskLevel(p.matrix)).toBe('high')
    const legs = (present: (boolean | null)[]) => ({ ...p.matrix, lethal_trifecta: false, rule_of_two_violated: false, trifecta: present.map((x, i) => ({ leg: `L${i}`, present: x, detail: '', based_on: [] })) })
    expect(riskLevel(legs([true, true, false]))).toBe('elevated')
    expect(riskLevel(legs([true, null, false]))).toBe('limited')
  })
})
