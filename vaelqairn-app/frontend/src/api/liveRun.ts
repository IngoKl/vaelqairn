/** A run while it is going: its event stream written into the query cache, which every view of the run reads. */
import { useQueryClient, type QueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { subscribeRun } from './client'
import { invalidateRuns, isActive, keys } from './hooks'
import type { Result, Run } from './types'

/** ``old`` with the ``rows`` it does not hold yet (by id) appended; ``old`` itself when there are none. */
export function appendNew(old: Result[] | undefined, rows: Result[]): Result[] | undefined {
  const seen = new Set((old ?? []).map((r) => r.id))
  const added = rows.filter((r) => !seen.has(r.id))
  return added.length ? [...(old ?? []), ...added] : old
}

/**
 * How long streamed results wait before they are shown. Each update recomputes the table, tabs and
 * summary over every loaded result, so a large run updates less often.
 */
export function flushDelay(loaded: number): number {
  return Math.min(2000, Math.max(250, loaded / 4))
}

/**
 * Keeps the results a live run streamed in the cached results list: a fetch of the list answers with
 * the rows of the moment it was sent and replaces the cache, so results that streamed in meanwhile
 * would be missing until the run ends. When such a fetch lands, the ``streamed`` rows it lacks are
 * appended again. Returns the function that stops this.
 */
export function keepStreamed(qc: QueryClient, runId: string, streamed: Result[]): () => void {
  return qc.getQueryCache().subscribe((ev) => {
    // A fetch that succeeded (``manual``: a ``setQueryData``, such as the one below).
    if (ev.type !== 'updated' || ev.action.type !== 'success' || ev.action.manual) return
    const [family, id] = ev.query.queryKey as readonly unknown[]
    if (family === keys.anyResults[0] && id === runId) qc.setQueryData<Result[]>(keys.results(runId), (old) => appendNew(old, streamed))
  })
}

/**
 * Keeps an open run current: its status, progress and results while it is ``active``, and once more when
 * it stops. Returns its log so far, and whether the event stream failed (it is then polled).
 */
export function useLiveRun(id: string | undefined, active: boolean): { logs: { ts: string; message: string }[]; streamLost: boolean } {
  const qc = useQueryClient()
  const [logs, setLogs] = useState<{ ts: string; message: string }[]>([])
  const [streamLost, setStreamLost] = useState(false)

  // When the run stops (live event, snapshot of an already finished run, or polling), reload its
  // results: results emitted before the event stream connected are otherwise missing.
  const wasActive = useRef(false)
  useEffect(() => {
    if (!id) return
    if (wasActive.current && !active) {
      qc.invalidateQueries({ queryKey: keys.results(id) })
      void invalidateRuns(qc) // the run moved between running and done
    }
    wasActive.current = active
  }, [id, active, qc])

  // Back in this tab: the run may have changed or been deleted in another one.
  useEffect(() => {
    if (!id) return
    const onVisible = () => {
      if (document.visibilityState === 'visible') void qc.invalidateQueries({ queryKey: keys.run(id) })
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => document.removeEventListener('visibilitychange', onVisible)
  }, [id, qc])

  // Fallback when the live event stream fails: poll until the run stops.
  useEffect(() => {
    if (!id || !active || !streamLost) return
    const t = setInterval(() => {
      qc.invalidateQueries({ queryKey: keys.run(id) })
      qc.invalidateQueries({ queryKey: keys.results(id) })
    }, 3000)
    return () => clearInterval(t)
  }, [id, active, streamLost, qc])

  useEffect(() => {
    if (!id || !active) return
    let pending: Result[] = []
    // Progress arrives with every result: applied with them, or the page would render per event.
    let progress: { done?: number; total?: number } | null = null
    let timer: ReturnType<typeof setTimeout> | null = null
    // Every result this stream delivered (see ``keepStreamed``).
    const streamed: Result[] = []
    const unwatch = keepStreamed(qc, id, streamed)
    const flush = () => {
      const batch = pending
      pending = []
      timer = null
      if (batch.length) qc.setQueryData<Result[]>(keys.results(id), (old) => appendNew(old, batch))
      const p = progress
      progress = null
      if (p) qc.setQueryData<Run>(keys.run(id), (old) => (old ? { ...old, progress_done: p.done ?? old.progress_done, progress_total: p.total ?? old.progress_total } : old))
    }
    const schedule = () => {
      timer ??= setTimeout(flush, flushDelay(qc.getQueryData<Result[]>(keys.results(id))?.length ?? 0))
    }
    // The server ends the stream after a run's final status (or at once for a finished run): that close
    // is the normal end, not a lost connection.
    let ended = false
    const unsub = subscribeRun(id, (ev) => {
      if (ev.type === 'snapshot') {
        // Also sent after a reconnect. It is newer than any progress still waiting.
        progress = null
        qc.setQueryData(keys.run(id), ev.run)
        setLogs(ev.log ?? [])
        if (!isActive(ev.run)) ended = true
        // Results recorded between the list's fetch and this stream (or while it was reconnecting)
        // are in neither. Join a fetch in flight first: fetch once more only if rows are still
        // missing. The server returns at most 20,000.
        const queryKey = keys.results(id)
        const expected = Math.min(ev.run.progress_done, 20_000)
        const behind = () => (qc.getQueryData<Result[]>(queryKey)?.length ?? 0) + pending.length < expected
        if (behind()) {
          void qc.refetchQueries({ queryKey }, { cancelRefetch: false }).then(() => (behind() ? qc.invalidateQueries({ queryKey }) : undefined))
        }
      } else if (ev.type === 'result') {
        pending.push(ev.result)
        streamed.push(ev.result)
        schedule()
      } else if (ev.type === 'progress') {
        progress = { done: ev.done ?? progress?.done, total: ev.total ?? progress?.total }
        schedule()
      } else if (ev.type === 'log') {
        setLogs((l) => [...l.slice(-299), { ts: ev.ts, message: ev.message }])
      } else if (ev.type === 'status') {
        // Stored before its event is sent, so the refetch has it (with the summary, unlike the event).
        if (!isActive(ev)) ended = true
        progress = null
        qc.invalidateQueries({ queryKey: keys.run(id) })
        qc.invalidateQueries({ queryKey: keys.results(id) })
        void invalidateRuns(qc) // the run moved between running and done
      }
    }, () => {
      if (!ended) setStreamLost(true)
    })
    return () => {
      unsub()
      unwatch()
      if (timer) clearTimeout(timer)
    }
  }, [id, active, qc])

  return { logs, streamLost }
}
