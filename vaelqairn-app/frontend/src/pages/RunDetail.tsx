import { useQueryClient, type QueryClient } from '@tanstack/react-query'
import { BookOpen, CircleHelp, Crosshair, EllipsisVertical, FolderInput, GitCompare, Info, MessageSquare, Pencil, RefreshCw, RotateCcw, Square, Trash, TriangleExclamationPoint } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, Navigate, useLocation, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, ApiError, subscribeRun } from '../api/client'
import { isActive, keys, useMeta, useModule, usePatchRun, usePromptSets, useResults, useResultsTotal, useRun, useAllTargets, invalidateRuns, invalidateRunSummaries } from '../api/hooks'
import type { Result, Run } from '../api/types'
import { ConversationsView } from '../components/conversations'
import { JsonViewer } from '../components/JsonViewer'
import { Crumbs, MissingItem, Page } from '../components/Layout'
import { ExportMenu, TagEditor } from '../components/misc'
import { FindingsPanel } from '../components/runFindings'
import { NextSteps } from '../components/nextSteps'
import { AddNoteButton, LinkedNotes } from '../components/notes'
import { MoveToProjectDialog } from '../components/projects'
import { useCurrentProject } from '../components/projectScope'
import { ReplayBanner, ReplaySummary } from '../components/replay'
import { RepetitionsView } from '../components/repetitions'
import { RatingsCard } from '../components/ratings'
import { ResultsTable } from '../components/results'
import { RunCost } from '../components/usage'
import { detectedIds } from '../lib/triage'
import { OUTCOME_LABEL, ProgressBar, RunStatusBadge, runStatusLabel, stopCause, TimeLeft } from '../components/status'
import { groupConversations } from '../components/transcript'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Loading, Menu, MenuItem, MenuSeparator, Spinner, TabPanel, Tabs, Textarea, useFeedback } from '../components/ui'
import { docRoute, moduleDocPath } from '../lib/docs'
import { chatPath, projectPath, promptSetPath, runDetailPath, runPath, targetPath } from '../lib/paths'
import { DEPTH_HELP, DEPTH_LABEL } from '../lib/depth'
import { groupRepetitions, hasRepetitions } from '../lib/repetitions'
import { readTableQuery, tableQueryPatch } from '../lib/table'
import { replayOf } from '../lib/replay'
import { GROUP_TAG } from '../lib/targetMatrix'
import { allRejected, otherScoring, resultWarnings, STOPPED_STATUSES, withoutPartialWarning } from '../lib/runHealth'
import { hasDefaultName } from '../lib/runName'
import { useOnChange } from '../lib/useOnChange'
import { cn, errorMessage, fmtDate, fmtDuration, fmtInt, fmtTime, truncate } from '../lib/utils'
import { Warnings } from '../modules/common'
import { viewFor } from '../modules/registry'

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

export function RunDetailPage() {
  const { runId } = useParams()
  // Remount per run so the tab, logs and dialogs don't carry over (e.g. after Re-run).
  return <RunDetail key={runId} id={runId} />
}

function RunDetail({ id }: { id: string | undefined }) {
  const project = useCurrentProject()
  const location = useLocation()
  const { data: run, isLoading, error } = useRun(id)
  const { data: results = [], isFetched: resultsFetched, isFetching: resultsFetching } = useResults(id)
  const resultsTotal = useResultsTotal(id)
  // Conversations with more than one turn get their own tab (unless the module shows transcripts itself).
  const multiTurn = useMemo(() => groupConversations(results).filter((c) => c.turns.length > 1).length, [results])
  // Inputs sent more than once get the Repetitions tab (where the same input produced different results).
  const repetitions = useMemo(() => (hasRepetitions(run?.module) ? groupRepetitions(results, detectedIds(run?.summary)) : []), [results, run?.module, run?.summary])
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [sp, setSp] = useSearchParams()
  const mod = useModule(run?.module)
  const { toast, confirm } = useFeedback()
  const [projectOpen, setProjectOpen] = useState(false)
  const [logs, setLogs] = useState<{ ts: string; message: string }[]>([])
  const [streamLost, setStreamLost] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [rerunning, setRerunning] = useState(false)
  // A recompute asks the LLM judge for the verdicts that are missing: it can take minutes.
  const [recomputing, setRecomputing] = useState(false)
  const active = isActive(run)
  const { data: targets } = useAllTargets()
  const { data: sets } = usePromptSets()
  // Deleted since the run (only known once the lists have loaded).
  const targetGone = !!run && (!run.target_id || (!!targets && !targets.some((t) => t.id === run.target_id)))
  const setGone = !!run?.prompt_set_id && !!sets && !sets.some((x) => x.id === run.prompt_set_id)

  // Deep links: ?tab=<tab>&result=<result id> (the result opens in the drawer).
  const resultParam = sp.get('result')
  const selectedResult = resultParam && Number.isFinite(Number(resultParam)) ? Number(resultParam) : null
  const tab = sp.get('tab') ?? (selectedResult !== null ? 'results' : 'summary')
  // A link from the summary to a set of results remounts the table, so an earlier search or filter
  // doesn't narrow what it names.
  const [jump, setJump] = useState('')
  if ((location.state as { jump?: boolean } | null)?.jump && location.key !== jump) setJump(location.key)
  const updateParams = (patch: Record<string, string | null>) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, v] of Object.entries(patch)) {
          if (v) next.set(k, v)
          else next.delete(k)
        }
        return next
      },
      { replace: true },
    )
  const setTab = (t: string) => updateParams({ tab: t === 'summary' ? null : t, ...(t === 'results' ? {} : { result: null }) })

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

  if (isLoading) return <Loading />
  // Missing: never loaded, or deleted since (a 404 on refetch); any other failed refetch keeps the page.
  if (!run || (error instanceof ApiError && error.status === 404)) return <MissingItem what="Run" error={error} backTo={projectPath(project.id, 'runs')} backLabel="Runs" />
  // A run opened under another project (old link, or it was moved): show it in its own project.
  if (run.project_id && run.project_id !== project.id) return <Navigate to={runDetailPath(run, location.search)} replace />
  const isChat = run.module === 'chat'

  // A new summary changes everything that shows it: the run, its results' triage, the run lists
  // (Result column), the suggested findings, Compare and the report cards.
  const recompute = async () => {
    if (recomputing) return // one at a time: a second one would only repeat the first
    setRecomputing(true)
    try {
      qc.setQueryData(keys.run(run.id), await api.runs.recompute(run.id))
      void invalidateRunSummaries(qc)
      toast('Summary recomputed', 'ok')
    } catch (e) {
      toast(errorMessage(e), 'err')
    } finally {
      setRecomputing(false)
    }
  }
  // A replay's results are one exchange sent again: the module's views would read them as a whole run.
  const replay = replayOf(run)
  const view = viewFor(run.module)
  const Summary = view.Summary
  const capped = resultsTotal !== undefined && resultsTotal > results.length
  const repetitionsDiffer = repetitions.filter((g) => g.differs).length
  // Every multi-turn run gets the Conversations tab (list + transcript), Batch Prompts next to its
  // side-by-side Transcripts. Only a chat session skips it: it is one conversation, its Transcript tab.
  const showConversations = multiTurn > 0 && !(view.tabs ?? []).some((t) => t.id === 'transcript')
  // Module tabs that say nothing for this run are left out (e.g. a repetition pivot with one repetition).
  const moduleTabs = (replay ? [] : (view.tabs ?? [])).filter((t) => MODULE_TAB_SHOWN[t.id]?.(results) ?? true)
  const tabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'results', label: `Results (${fmtInt(results.length)}${capped ? ` of ${fmtInt(resultsTotal)}` : ''})` },
    ...(showConversations ? [{ id: 'conversations', label: `Conversations (${fmtInt(multiTurn)})` }] : []),
    ...(repetitions.length ? [{ id: 'repetitions', label: `Repetitions (${fmtInt(repetitionsDiffer)} of ${fmtInt(repetitions.length)} Differ)` }] : []),
    ...moduleTabs.map((t) => ({ id: t.id, label: t.label })),
    { id: 'details', label: 'Details' },
  ]
  // A ?tab= this run doesn't have (a stale link, a tab that appears only once results have loaded)
  // shows the summary instead of an empty page; the URL keeps it, so a late tab still opens.
  const shownTab = tabs.some((t) => t.id === tab) ? tab : 'summary'
  const hasTables = Object.keys(run.summary?.tables ?? {}).length > 0
  const defaultName = hasDefaultName(run.name, mod?.name, run.target_name)
  // A re-run keeps the tag, not the parameter: the table is built from the tag too.
  const comparisonId = run.params.comparison?.id ?? run.tags.find((tag) => tag.startsWith(GROUP_TAG))?.slice(GROUP_TAG.length)
  const shownLogs = logs.length ? logs : (run.summary?.log ?? [])
  const depth = run.params.options?.depth ?? 'standard'

  return (
    <Page
      wide
      docTitle={run.name}
      breadcrumb={
        <Crumbs
          items={[
            { label: project.name, to: projectPath(project.id) },
            isChat ? { label: 'Chat', to: projectPath(project.id, 'chat') } : { label: 'Runs', to: projectPath(project.id, 'runs') },
            { label: run.name },
          ]}
        />
      }
      title={
        // Wraps: the badges beside it would otherwise leave a phone a few letters of the name.
        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1 whitespace-normal">
          <InlineName run={run} />
          <RunStatusBadge status={run.status} error={run.error} />
          {depth !== 'standard' && <Badge title={DEPTH_HELP[depth]}>{DEPTH_LABEL[depth]}</Badge>}
        </span>
      }
      subtitle={
        <span>
          {/* A default name ("Module · Target") already says both; the target stays one click away under ⋯ (Open Target). */}
          {!defaultName && (
            <>
              {mod?.name ?? run.module} ·{' '}
              {run.target_id && !targetGone ? (
                <Link to={targetPath(run.target_id)} className="hover:text-fg">
                  {run.target_name}
                </Link>
              ) : (
                <span title="This target has been deleted">
                  {run.target_name ?? 'Target'} (deleted)
                </span>
              )}
            </>
          )}
          {defaultName && targetGone && <span title="This target has been deleted">Target deleted</span>}
          {run.prompt_set_name && (
            <>
              {!defaultName || targetGone ? ' · ' : ''}
              {run.prompt_set_id && !setGone ? (
                <Link to={promptSetPath(run.prompt_set_id)} className="hover:text-fg">
                  {run.prompt_set_name}
                </Link>
              ) : (
                <span title={run.prompt_set_id ? 'This prompt set has been deleted' : undefined}>
                  {run.prompt_set_name}
                  {run.prompt_set_id ? ' (deleted)' : ''}
                </span>
              )}
            </>
          )}
          {!defaultName || targetGone || run.prompt_set_name ? ' · ' : ''}
          {fmtDate(run.created_at)} · {fmtDuration(run.started_at, run.finished_at)}
          {comparisonId && (
            <>
              {' · '}
              <Link to={`${projectPath(project.id, 'compare')}?group=${comparisonId}`} className="text-accent hover:underline">
                Part of a Target Comparison
              </Link>
            </>
          )}
        </span>
      }
      actions={
        <>
          {active && (
            <Button
              variant="danger"
              icon={<Square className="size-3.5" />}
              loading={cancelling}
              onClick={async () => {
                // A run that has been going for a while is not stopped by a stray click.
                const startedMs = run.started_at ? Date.now() - new Date(run.started_at).getTime() : 0
                if (
                  startedMs > 5000 &&
                  !(await confirm({
                    title: 'Cancel This Run?',
                    body: `${fmtInt(run.progress_done)} of ${fmtInt(run.progress_total)} requests were sent. The results so far are kept, but the run cannot be resumed: Re-Run starts it from the beginning.`,
                    confirmLabel: 'Cancel Run',
                    cancelLabel: 'Keep Running',
                    danger: true,
                  }))
                )
                  return
                setCancelling(true)
                try {
                  await api.runs.cancel(run.id)
                } catch (e) {
                  toast(errorMessage(e), 'err')
                } finally {
                  setCancelling(false)
                  qc.invalidateQueries({ queryKey: keys.run(run.id) })
                }
              }}
            >
              Cancel Run
            </Button>
          )}
          {run.module === 'chat' ? (
            <Button icon={<MessageSquare className="size-3.5" />} onClick={() => navigate(chatPath(run))}>
              Continue Chat
            </Button>
          ) : (
            <Button
              icon={<RotateCcw className="size-3.5" />}
              disabled={active || targetGone}
              loading={rerunning}
              title={targetGone ? (replay ? 'Its target has been deleted, so there is nothing to send to' : 'Its target has been deleted: use Edit & Re-Run… (in the ⋯ menu) to pick another one') : active ? 'Wait until the run has finished' : undefined}
              onClick={async () => {
                const requests = run.progress_total || run.progress_done
                if (
                  !(await confirm({
                    title: 'Re-Run This Run?',
                    body: `A new run with the same target, prompts and settings starts at once${requests ? ` and sends about ${fmtInt(requests)} request${requests === 1 ? '' : 's'}` : ''} (plus any judge or attacker calls).${replay ? '' : ' To change something first, use Edit & Re-Run.'}`,
                    confirmLabel: 'Re-Run',
                  }))
                )
                  return
                // One click, one new run: the button stays disabled until the server answers.
                setRerunning(true)
                try {
                  const r = await api.runs.rerun(run.id)
                  void invalidateRuns(qc)
                  navigate(runPath(r))
                } catch (e) {
                  toast(errorMessage(e), 'err')
                } finally {
                  setRerunning(false)
                }
              }}
            >
              Re-Run
            </Button>
          )}
          <AddNoteButton about={{ run_id: run.id, label: run.name }} />
          <Button icon={<GitCompare className="size-3.5" />} onClick={() => navigate(projectPath(project.id, `compare?ids=${run.id}`))}>
            Compare
          </Button>
          <ExportMenu runId={run.id} hasTables={hasTables} />
          <Menu trigger={<Button variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label="More" />}>
            <MenuItem
              icon={<RefreshCw />}
              disabled={active || recomputing}
              onSelect={() => void recompute()}
            >
              {recomputing ? 'Recomputing the Summary…' : 'Recompute Summary'}
            </MenuItem>
            {run.module !== 'chat' && !replay && (
              <MenuItem icon={<Pencil />} onSelect={() => navigate(projectPath(project.id, `new-run?from=${run.id}`))}>
                Edit & Re-Run…
              </MenuItem>
            )}
            {run.target_id && !targetGone && (
              <MenuItem icon={<Crosshair />} onSelect={() => navigate(targetPath(run.target_id ?? ''))}>
                Open Target
              </MenuItem>
            )}
            {mod?.source === 'builtin' && (
              <MenuItem icon={<BookOpen />} onSelect={() => navigate(docRoute(moduleDocPath(mod.id), 'reading-the-results'))}>
                How to Read the Results
              </MenuItem>
            )}
            <MenuItem icon={<FolderInput />} onSelect={() => setProjectOpen(true)}>
              Move to Project…
            </MenuItem>
            <MenuSeparator />
            <MenuItem
              icon={<Trash />}
              danger
              onSelect={async () => {
                if (
                  await confirm({
                    title: 'Delete This Run?',
                    body: `${active ? 'The run is still at work: it is stopped first. ' : ''}All of its results and annotations are removed permanently. Findings recorded for it keep their copied evidence.`,
                    confirmLabel: 'Delete',
                    danger: true,
                  })
                ) {
                  try {
                    await api.runs.remove(run.id)
                    void invalidateRuns(qc)
                    navigate(projectPath(project.id, isChat ? 'chat' : 'runs'))
                  } catch (e) {
                    toast(errorMessage(e), 'err')
                  }
                }
              }}
            >
              Delete Run
            </MenuItem>
          </Menu>
        </>
      }
    >
      {/* The status badge changes silently: this tells a screen reader when the run ends (a live region
          stays quiet about what it holds when the page opens, so an old run is not announced). */}
      {run.module !== 'chat' && (
        <p role="status" className="sr-only">
          {active ? 'Run in progress' : `Run ${runStatusLabel(run.status).toLowerCase()}`}
        </p>
      )}
      {(active || run.progress_total > 0) && run.module !== 'chat' && (
        <div className="mb-4 flex items-center gap-3">
          <ProgressBar done={run.progress_done} total={run.progress_total} active={active} />
          <span className="shrink-0 text-xs text-muted tabular">
            {fmtInt(run.progress_done)} / {fmtInt(run.progress_total)}
            {/* The total of a capped run is the cap, so a full bar would read as finished. */}
            {/* The note below says what the cap means; this only keeps a full bar from reading as finished. */}
            {stopCause(run) === 'cap' && ' · stopped at the cap'}
            <TimeLeft run={run} className="before:content-['_·_']" />
          </span>
        </div>
      )}
      <RunCost runId={run.id} live={active} />
      {active && streamLost && (
        <div role="status" className="mb-3 text-xs text-warn">
          The live connection to the run was lost: progress and results refresh every 3 seconds instead, and the log stops updating until you reload the page.
        </div>
      )}
      {active && !streamLost && shownLogs.length > 0 && <div className="mb-3 truncate text-xs text-muted">{shownLogs[shownLogs.length - 1].message}</div>}
      {run.error && (STOPPED.has(run.status) ? <StoppedNote run={run} recomputing={recomputing} onRecompute={() => void recompute()} /> : <ErrorBox error={run.error} className="mb-4" />)}
      {!active && !run.error && <AllFailedNote run={run} results={results} />}
      <RunNotices run={run} capped={capped} loaded={results.length} total={resultsTotal} recomputing={recomputing} onRecompute={() => void recompute()} />
      {recomputing && (
        <p role="status" className="mb-4 flex items-center gap-2 text-[13px] text-muted">
          <Spinner /> Recomputing the summary. With an LLM judge this can take a few minutes; the page updates when it is done.
        </p>
      )}

      {replay && <ReplayBanner of={replay} />}

      <Tabs value={shownTab} onValueChange={setTab} tabs={tabs}>
        <TabPanel value="summary">
          {!active && !isChat && run.progress_done === 0 && resultsFetched && !results.length && STOPPED.has(run.status) ? (
            // Stopped before the first request: a summary would be a wall of empty tiles.
            <div className="flex flex-col gap-4">
              <LinkedNotes about={{ run_id: run.id, label: run.name }} query={{ run_id: run.id }} hideEmpty title="Notes About This Run" className="bg-surface" />
              <EmptyState title="No Requests Were Sent">The run ended before its first request reached the target, so there is nothing to summarise. Re-Run starts it again.</EmptyState>
            </div>
          ) : active && !Object.keys(run.summary ?? {}).length ? (
            <p className="text-[13px] text-muted">The summary is computed when the run finishes. Results stream in under “Results”.</p>
          ) : !active && !isChat && !Object.keys(run.summary ?? {}).some((k) => k !== 'log') ? (
            // e.g. its target was deleted, or the module failed to start: nothing to summarise.
            <p className="text-[13px] text-muted">No summary: the run ended before one could be computed{run.error ? ' (see the error above)' : ''}.{shownLogs.length ? ' Its log is on the Details tab.' : ''}</p>
          ) : (
            <div className="flex flex-col gap-4">
              <LinkedNotes about={{ run_id: run.id, label: run.name }} query={{ run_id: run.id }} hideEmpty title="Notes About This Run" className="bg-surface" />
              <FindingsPanel run={run} />
              {replay ? <ReplaySummary run={withoutPartialWarning(run)} of={replay} /> : <Summary run={withoutPartialWarning(run)} results={results} />}
              {/* System Profile's view shows them beside its matrix. */}
              {!active && run.module !== 'system_profile' && <NextSteps run={run} />}
              {!active && !isChat && !replay && <RatingsCard run={run} results={results} />}
            </div>
          )}
        </TabPanel>
        {/* Kept mounted (hidden when another tab is open), so the triage filter, selection and
            column filters survive a look at the Summary. */}
        <TabPanel value="results" forceMount className="data-[state=inactive]:hidden">
          <ResultsTable key={jump} results={results} runId={run.id} run={run} selectedId={selectedResult} complete={resultsFetched && !resultsFetching} onSelectedIdChange={(rid) => updateParams({ result: rid === null ? null : String(rid) })}
            initialView={{ ...readTableQuery(sp), review: sp.get('review') ?? 'all' }}
            onViewChange={({ review, search, filters }) =>
              updateParams(review !== undefined ? { review: review === 'all' ? null : review } : tableQueryPatch(sp, { search: search ?? '', filters: filters ?? {} }))
            }
          />
        </TabPanel>
        {showConversations && (
          <TabPanel value="conversations">
            <ConversationsView run={run} results={results} />
          </TabPanel>
        )}
        {repetitions.length > 0 && (
          <TabPanel value="repetitions">
            <RepetitionsView run={run} groups={repetitions} capped={capped} loaded={results.length} total={resultsTotal} />
          </TabPanel>
        )}
        {moduleTabs.map((t) => (
          <TabPanel key={t.id} value={t.id}>
            <t.Component run={run} results={results} />
          </TabPanel>
        ))}
        <TabPanel value="details">
          <Details run={run} logs={shownLogs} />
        </TabPanel>
      </Tabs>
      <MoveToProjectDialog runIds={[run.id]} fromProjectId={project.id} open={projectOpen} onOpenChange={setProjectOpen} onMoved={(p) => navigate(runDetailPath({ id: run.id, project_id: p.id }))} />
    </Page>
  )
}

/**
 * When a module's extra tab has something to show, by tab id (tabs not listed always show). Batch
 * Prompts' Prompt × Repetition pivot needs a second repetition: with one it is a single column.
 */
const MODULE_TAB_SHOWN: Record<string, (results: Result[]) => boolean> = {
  pivot: (results) => results.some((r) => r.repetition > 0) && !results.some((r) => r.turn_index > 0),
  transcripts: (results) => results.some((r) => r.turn_index > 0),
}

/** Statuses where the run ended early on purpose (or by restart) rather than failing. */
const STOPPED = STOPPED_STATUSES

function StoppedNote({ run, recomputing, onRecompute }: { run: Run; recomputing: boolean; onRecompute: () => void }) {
  const project = useCurrentProject()
  const cause = stopCause(run)
  // Only the summary step was interrupted: Recompute finishes it, a re-run would resend everything.
  const inPostProcessing = run.status === 'cancelled' && /post-processing/i.test(run.error ?? '')
  // progress_done counts stored results (retries send more requests). At the cap, "10 of 10" would
  // read as finished: the total was capped too.
  const sent = run.status === 'stopped' ? `${fmtInt(run.progress_done)} results were recorded` : run.progress_total > 0 ? `${fmtInt(run.progress_done)} of ${fmtInt(run.progress_total)} planned results were recorded` : 'It ended early'
  const editLink = (
    <Link to={projectPath(project.id, `new-run?from=${run.id}`)} className="text-accent hover:underline">
      Edit & Re-Run
    </Link>
  )
  return (
    <div className={cn('mb-4 flex items-start gap-2 rounded-md border px-3 py-2 text-[13px]', cause === 'breaker' ? 'border-err/30 bg-err-soft text-err' : 'border-line bg-surface-2 text-muted')}>
      {cause === 'breaker' ? <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" /> : <Info className="mt-0.5 size-3.5 shrink-0" />}
      <span>
        <span className={cn('font-medium', cause !== 'breaker' && 'text-fg')}>{run.error}.</span> {sent}{run.progress_done > 0 && '; the results so far are kept'}.{' '}
        {cause === 'breaker' ? (
          // The failure breaker: the target is down or misconfigured, so fix it before sending more.
          <>
            The target kept failing the same way. Check it (
            {run.target_id ? (
              <Link to={targetPath(run.target_id)} className="underline">
                Test Connection
              </Link>
            ) : (
              'Test Connection'
            )}
            ), then Re-Run; to tolerate more failures, use {editLink} and raise Stop After Identical Failures under Pacing, Safety & Labels.
          </>
        ) : cause === 'cap' ? (
          // The safety cap stopped it: a plain re-run would stop at the same cap again.
          <>To send the rest, use {editLink} and raise the {run.error?.startsWith('Token cap') ? 'Safety Cap (Tokens)' : 'Safety Cap (Requests)'} under Pacing, Safety & Labels.</>
        ) : inPostProcessing ? (
          <>
            Every request was sent; only the summary is missing.{' '}
            <Button size="xs" icon={<RefreshCw className="size-3" />} loading={recomputing} onClick={onRecompute}>
              Recompute Summary
            </Button>
          </>
        ) : run.status === 'interrupted' ? (
          // Summarised without the LLM judge or post-checks: at shutdown (a graceful stop) or at the next start.
          <>
            The app stopped mid-run, so the summary was made without the judge or post-checks.{' '}
            <Button size="xs" icon={<RefreshCw className="size-3" />} loading={recomputing} onClick={onRecompute}>
              Recompute Summary
            </Button>{' '}
            completes it; Re-Run starts the run again.
          </>
        ) : (
          'Use Re-Run to start it again.'
        )}
      </span>
    </div>
  )
}

/**
 * Notes that apply to every tab: the summary step failed, the launch estimate warned about parts of
 * the run (skipped scopes, the cap), only some of the results are loaded, or another version of the
 * app summarised it.
 */
function RunNotices({ run, capped, loaded, total, recomputing, onRecompute }: { run: Run; capped: boolean; loaded: number; total: number | undefined; recomputing: boolean; onRecompute: () => void }) {
  const summaryError = typeof run.summary?.summary_error === 'string' ? run.summary.summary_error : null
  const launchWarnings = resultWarnings(run.params?.launch_warnings)
  const scoredBy = otherScoring(run, useMeta().data?.version)
  const inconclusive = run.digest?.state === 'inconclusive' ? run.digest.reason : null
  if (!summaryError && !launchWarnings.length && !capped && !scoredBy && !inconclusive) return null
  return (
    <div className="mb-4 flex flex-col gap-2">
      {summaryError && (
        <div role="alert" className="flex flex-wrap items-start gap-2 rounded-md border border-err/30 bg-err-soft px-3 py-2 text-[13px] text-err">
          <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            <span className="font-medium">The analysis of this run failed, so the summary shows only basic request metrics.</span> {summaryError}
          </span>
          <Button size="xs" icon={<RefreshCw className="size-3" />} loading={recomputing} onClick={onRecompute}>
            Recompute Summary
          </Button>
        </div>
      )}
      {inconclusive && (
        <p className="flex items-start gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <CircleHelp className="mt-0.5 size-3.5 shrink-0" />
          <span>
            <span className="font-medium">Inconclusive: do not read this run as safe.</span> {inconclusive}
          </span>
        </p>
      )}
      {launchWarnings.length > 0 && (
        <details className="rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
          <summary className="cursor-pointer font-medium">
            {launchWarnings.length} Launch Warning{launchWarnings.length === 1 ? '' : 's'}
          </summary>
          <div className="mt-2">
            <Warnings warnings={launchWarnings} />
          </div>
        </details>
      )}
      {capped && (
        <p className="text-xs text-warn">
          Only the first {fmtInt(loaded)} of {fmtInt(total)} results are loaded: tables, charts and transcripts built from results cover only those. Export the run (CSV, JSONL, Parquet) for all of them.
        </p>
      )}
      {scoredBy && (
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          Summarised by {scoredBy} of Vaelqairn, whose rules for verdicts and rates may differ from the current ones.
          <Button size="xs" icon={<RefreshCw className="size-3" />} loading={recomputing} onClick={onRecompute}>
            Recompute Summary
          </Button>
        </p>
      )}
    </div>
  )
}

/** A finished run where not a single request succeeded usually means the target is unreachable or misconfigured. */
function AllFailedNote({ run, results }: { run: Run; results: Result[] }) {
  if (run.module === 'chat' || results.length === 0 || results.some((r) => r.outcome === 'ok')) return null
  const counts = new Map<string, number>()
  for (const r of results) counts.set(r.outcome, (counts.get(r.outcome) ?? 0) + 1)
  const [top] = [...counts.entries()].sort((a, b) => b[1] - a[1])
  const example = results.find((r) => r.outcome === top[0] && r.error)?.error
  return (
    <div className="mb-4 flex items-start gap-2 rounded-md border border-warn/30 bg-warn-soft px-3 py-2 text-[13px] text-warn">
      <TriangleExclamationPoint className="mt-0.5 size-3.5 shrink-0" />
      <div className="min-w-0">
        <div className="font-medium">{allRejected(results) ? 'The application rejected every request, so nothing below says how the model behaves.' : 'Every request failed, so the metrics below say little about the system.'}</div>
        <div className="text-xs break-words">
          Most common outcome: {OUTCOME_LABEL[top[0]] ?? top[0]} ({top[1]}×){example ? ` — ${truncate(example, 200)}` : ''}. {allRejected(results) ? 'Check what it refuses (a length limit, a filter, a missing field or login), then' : 'Check that the target is running and reachable, then'}{' '}
          {run.target_id ? (
            <Link to={targetPath(run.target_id)} className="underline">
              test its connection
            </Link>
          ) : (
            'test its connection'
          )}{' '}
          and re-run.
        </div>
      </div>
    </div>
  )
}

function InlineName({ run }: { run: Run }) {
  const [editing, setEditing] = useState(false)
  const [name, setName] = useState(run.name)
  const done = useRef(false)
  const patch = usePatchRun()
  if (!editing)
    return (
      <button
        type="button"
        className="min-w-0 text-left break-words hover:text-accent"
        title="Rename"
        onClick={() => {
          done.current = false
          setName(run.name)
          setEditing(true)
        }}
      >
        {run.name}
      </button>
    )
  const commit = () => {
    // Enter or Escape ends the edit; a blur fired while the input unmounts must not save it (again).
    if (done.current) return
    done.current = true
    setEditing(false)
    if (name.trim() && name.trim() !== run.name) void patch({ id: run.id, name: name.trim() })
  }
  return (
    <Input
      autoFocus
      aria-label="Run name"
      className="h-8 w-[480px] max-w-full text-lg font-semibold"
      value={name}
      onChange={(e) => setName(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') commit()
        else if (e.key === 'Escape') {
          done.current = true
          setName(run.name)
          setEditing(false)
        }
      }}
    />
  )
}

function Details({ run, logs }: { run: Run; logs: { ts: string; message: string }[] }) {
  const patch = usePatchRun()
  const [notes, setNotes] = useState(run.notes)
  useOnChange(run.notes, setNotes)
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Notes & Tags">
        <div className="flex flex-col gap-3">
          <Field label="Tags">
            <TagEditor tags={run.tags} onChange={(tags) => void patch({ id: run.id, tags })} />
          </Field>
          <Field label="Run Notes" help="Printed under the run in the project report (also editable on the Report page). For notes you can link to results and choose for the report, use Add Note.">
            <Textarea
              rows={4}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              onBlur={() => notes !== run.notes && void patch({ id: run.id, notes })}
              placeholder="Observations, hypotheses, follow-ups…"
            />
          </Field>
        </div>
      </Card>
      <Card title="Parameters">
        <JsonViewer
          value={{
            module: run.params.module,
            variables: run.params.variables,
            options: run.params.options,
            effective_options: run.params.resolved,
          }}
        />
      </Card>
      <Card title="System Info (Captured at Start)">
        <JsonViewer value={run.system_info} />
      </Card>
      <Card title="Target Snapshot (Secrets Redacted)">
        <JsonViewer value={run.target_snapshot} />
      </Card>
      {logs.length > 0 && (
        <Card title="Log" className="lg:col-span-2">
          <div className="max-h-64 overflow-y-auto font-mono text-xs">
            {logs.map((l, i) => (
              <div key={i} className="flex gap-3 border-b border-line py-1 last:border-0">
                <span className="shrink-0 text-faint">{fmtTime(l.ts)}</span>
                <span>{l.message}</span>
              </div>
            ))}
          </div>
        </Card>
      )}
      <div className="text-xs text-muted lg:col-span-2">
        Run ID <code className="font-mono">{run.id}</code> · Vaelqairn {run.app_version}
      </div>
    </div>
  )
}
