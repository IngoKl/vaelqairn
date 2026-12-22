import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { loadView } from './registry'

const run = {
  id: 'r1',
  project_id: 'p1',
  module: 'surface_discovery',
  params: {},
  summary: {
    headline: 'Mapped 12 endpoints on example.test.',
    metrics: { endpoints: 12 },
    security: { headline: { label: 'Endpoints Discovered', value: 12, format: 'num' }, breakdowns: [], examples: [] },
    surface_discovery: { origin: 'https://example.test', tree: [], endpoints: [], forms: [], headers: {}, ai: { docs: [], manifests: [], referenced_specs: [], mcp_servers: [], ai_crawlers: {} } },
  },
} as unknown as Run

describe('Site & API Discovery view', () => {
  it('shows the one-sentence result once, above the headline number', async () => {
    const { Summary } = await loadView('surface_discovery')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
    const html = renderToString(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Summary run={run} results={[]} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(html.split('Mapped 12 endpoints on example.test.')).toHaveLength(2)
    expect(html.indexOf('Mapped 12 endpoints')).toBeLessThan(html.indexOf('Endpoints Discovered'))
    expect(html).toContain('https://example.test')
  })
})
