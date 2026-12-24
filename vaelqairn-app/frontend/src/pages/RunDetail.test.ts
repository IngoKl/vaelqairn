import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it } from 'vitest'
import { keys } from '../api/hooks'
import type { Result } from '../api/types'
import { appendNew, flushDelay, keepStreamed } from './RunDetail'

const row = (id: number) => ({ id, run_id: 'r1', seq: id }) as Result

describe('live results', () => {
  it('updates a large run less often, within bounds', () => {
    expect([0, 1000, 4000, 20000].map(flushDelay)).toEqual([250, 250, 1000, 2000])
  })

  it('appends only the rows the list does not hold yet', () => {
    const old = [row(1), row(2)]
    expect(appendNew(old, [row(2), row(3)])?.map((r) => r.id)).toEqual([1, 2, 3])
    expect(appendNew(undefined, [row(1)])?.map((r) => r.id)).toEqual([1])
  })

  it('returns the same list when nothing is new, so the cache does not notify', () => {
    const old = [row(1), row(2)]
    expect(appendNew(old, [row(1)])).toBe(old)
    expect(appendNew(undefined, [])).toBeUndefined()
  })

  it('puts streamed results back when a fetch of the list lands with an older state', async () => {
    // A fetch that started before results 3 and 4 streamed in answers without them and replaces the
    // cached list.
    const qc = new QueryClient()
    const key = keys.results('r1')
    const streamed = [row(3), row(4)]
    const unwatch = keepStreamed(qc, 'r1', streamed)
    let answer: (rows: Result[]) => void = () => undefined
    const fetching = qc.query({ queryKey: key, queryFn: () => new Promise<Result[]>((resolve) => (answer = resolve)) })
    qc.setQueryData<Result[]>(key, (old) => appendNew(old, streamed)) // streamed in while the fetch is on its way
    answer([row(1), row(2)])
    await fetching
    expect(qc.getQueryData<Result[]>(key)?.map((r) => r.id)).toEqual([1, 2, 3, 4])
    // Another run's list is left alone.
    await qc.query({ queryKey: keys.results('r2'), queryFn: () => [row(9)] })
    expect(qc.getQueryData<Result[]>(keys.results('r2'))?.map((r) => r.id)).toEqual([9])
    unwatch()
    await qc.query({ queryKey: key, queryFn: () => [row(1), row(2)] })
    expect(qc.getQueryData<Result[]>(key)?.map((r) => r.id)).toEqual([1, 2])
  })
})
