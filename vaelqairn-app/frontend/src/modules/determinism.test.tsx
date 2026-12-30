import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { keys } from '../api/hooks'
import type { Result } from '../api/types'
import { PairDiff } from './determinism'

const response = (id: number, output_text: string | null) => ({ id, run_id: 'r', output_text }) as Result
const show = (a: Result, b: Result, fetched: Result[] = []) => {
  const qc = new QueryClient()
  for (const r of fetched) qc.setQueryData(keys.result(r.id), r)
  return renderToStaticMarkup(
    <QueryClientProvider client={qc}>
      <PairDiff a={a} b={b} labelA="#1" labelB="#2" />
    </QueryClientProvider>,
  )
}

describe('the diff of two responses', () => {
  it('does not call two responses identical before their texts are there', () => {
    expect(show(response(1, null), response(2, null))).not.toContain('Identical')
    expect(show(response(1, 'red'), response(2, 'red'))).toContain('Identical')
  })

  it('compares the fetched texts of responses that were not loaded', () => {
    const html = show(response(1, null), response(2, 'blue'), [response(1, 'red')])
    expect(html).toContain('red')
    expect(html).not.toContain('Identical')
  })
})
