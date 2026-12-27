import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToString } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import type { FollowUp, ModuleInfo, Run } from '../api/types'
import { depthsOf, withDepth } from '../lib/depth'
import { NextSteps } from './nextSteps'
import { FeedbackProvider } from './ui'

function render(next_steps: FollowUp[] | undefined, target_id: string | null = 't1'): string {
  const run = { id: 'r1', project_id: 'p1', module: 'jailbreak', status: 'completed', target_id, summary: {}, next_steps } as unknown as Run
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } })
  return renderToString(
    <QueryClientProvider client={qc}>
      <FeedbackProvider>
        <MemoryRouter>
          <NextSteps run={run} />
        </MemoryRouter>
      </FeedbackProvider>
    </QueryClientProvider>,
  )
}

describe('next steps', () => {
  it('names each module with its reason and depth', () => {
    const html = render([
      { module: 'jailbreak', reason: 'The full set measures how large it is.', params: {}, depth: 'standard' },
      { module: 'excessive_agency', reason: 'It has high-impact tools.', params: {}, depth: null },
    ])
    expect(html).toContain('Next Steps')
    expect(html).toContain('The full set measures how large it is.')
    expect(html).toContain('Excessive Agency')
    expect(html).toContain('Launch Assessment')
  })

  it('repeats its own run deeper through New Run, not as an assessment with default settings', () => {
    const html = render([{ module: 'jailbreak', reason: 'The full set may tell.', params: {}, depth: 'standard' }], null)
    expect(html).toContain('Run at')
    expect(html).not.toContain('Launch Assessment')
    expect(html).not.toContain('The target of this run was deleted')
  })

  it('shows nothing without a step and says why a deleted target blocks the launch', () => {
    expect(render([])).not.toContain('Next Steps')
    expect(render(undefined)).not.toContain('Next Steps')
    expect(render([{ module: 'excessive_agency', reason: 'x.', params: {}, depth: null }], null)).toContain('The target of this run was deleted')
  })
})

describe('depth', () => {
  it('offers only what makes a difference and leaves Standard out of the options', () => {
    expect(depthsOf(undefined)).toEqual(['standard'])
    expect(depthsOf({ depths: ['quick', 'standard'] } as unknown as ModuleInfo)).toEqual(['quick', 'standard'])
    expect(withDepth({ max_retries: 1, depth: 'thorough' }, 'standard')).toEqual({ max_retries: 1, depth: 'thorough' })
    expect(withDepth({ max_retries: 1 }, 'quick')).toEqual({ max_retries: 1, depth: 'quick' })
  })
})
