import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, BrainCircuit, Copy, Download, EllipsisVertical, Gauge, Pencil, Plus, Scale, Square, Target as TargetIcon, Trash, Upload } from 'lucide-react'
import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useDownload, useHelperModels, useMeta, useSettings } from '../api/hooks'
import type { BenchmarkStatus, Target } from '../api/types'
import { Page } from '../components/Layout'
import { useOpenInLastProject } from '../components/projectScope'
import { useTargetActions } from '../components/target/targetActions'
import { TargetEditor } from '../components/target/TargetEditor'
import { Badge, Button, EmptyState, ErrorBox, Loading, Menu, MenuItem, MenuSeparator, Th, useFeedback } from '../components/ui'
import { fmtPrice } from '../lib/cost'
import { bestValue, defaultJobs, fmtModelTime, MEASURES, sortValue, type Measure } from '../lib/helperModels'
import { sortRows } from '../lib/table'
import { asText, cn, errorMessage, fmtRelative, isolate, plural } from '../lib/utils'

/** The models Vaelqairn uses itself, side by side with how fast they are. */
export function HelperModelsPage() {
  const { data: models, isLoading, error } = useHelperModels()
  const { data: settings } = useSettings()
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const download = useDownload()
  const openInProject = useOpenInLastProject()
  const { toast } = useFeedback()
  const actions = useTargetActions('helper')
  const [editing, setEditing] = useState<Target | 'new' | null>(null)
  const [sort, setSort] = useState<Measure | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const { data: status } = useQuery({
    queryKey: keys.modelBenchmarks,
    queryFn: api.helperModels.benchmarks,
    refetchInterval: (q) => (q.state.data?.running || q.state.data?.queued.length ? 1000 : false),
  })
  const running = status?.running ?? null
  const busy = !!running || !!status?.queued.length
  // A model's result is there once the next one starts, or none is left. A quick one may never be seen running.
  const measuring = running?.target_id ?? null
  useEffect(() => {
    void qc.invalidateQueries({ queryKey: keys.targets })
  }, [measuring, busy, qc])

  const [sp, setSp] = useSearchParams()
  const editParam = sp.get('edit')
  const openFromLink = useEffectEvent((id: string, list: Target[]) => {
    const t = list.find((x) => x.id === id)
    if (t) setEditing(t)
    else toast('That helper model no longer exists', 'err')
    setSp({}, { replace: true })
  })
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- follows the URL, once the list has loaded
    if (editParam && models) openFromLink(editParam, models)
  }, [editParam, models])

  const follow = async (act: Promise<BenchmarkStatus>) => {
    try {
      qc.setQueryData(keys.modelBenchmarks, await act)
    } catch (e) {
      toast(errorMessage(e), 'err')
    }
  }
  const benchmark = (ids: string[]) => void follow(api.helperModels.benchmark(ids))
  const installed = (t: Target) => !meta || meta.connectors.some((c) => c.type_id === t.connector_type)

  const shown = models && (sort ? sortRows(models, sortValue(sort), sort.low ? 'asc' : 'desc') : models)
  const best = Object.fromEntries(MEASURES.map((m) => [m.key, bestValue(m, models ?? [])]))

  const state = (t: Target) => {
    if (running?.target_id === t.id) return `Measuring… ${running.total ? `${running.done} of ${running.total}` : ''}`
    if (status?.queued.includes(t.id)) return 'Waiting'
    if (!t.benchmark) return 'Not measured yet'
    if (t.benchmark.error) return ''
    const failed = t.benchmark.failed ? ` · ${plural(t.benchmark.failed, 'request')} failed` : ''
    return `Measured ${fmtRelative(t.benchmark.at)}${failed}${t.benchmark.outdated ? ' · settings changed since' : ''}`
  }

  return (
    <Page
      title="Helper Models"
      subtitle="The models Vaelqairn uses itself, such as judges, attackers and planners. They are not tested. Pick the defaults in Settings."
      actions={
        <>
          <input
            ref={fileRef}
            type="file"
            name="helper-model-import"
            accept=".json,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = '' // allow importing the same file again
              if (f) void actions.importFile(f)
            }}
          />
          <Button icon={<Upload className="size-3.5" />} onClick={() => fileRef.current?.click()}>
            Import
          </Button>
          {busy ? (
            <Button icon={<Square className="size-3.5" />} onClick={() => void follow(api.helperModels.stopBenchmarks())}>
              Stop Benchmark
            </Button>
          ) : (
            <Button icon={<Gauge className="size-3.5" />} disabled={!models?.some(installed)} onClick={() => benchmark((models ?? []).filter(installed).map((t) => t.id))}>
              Benchmark All
            </Button>
          )}
          <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
            New Helper Model
          </Button>
        </>
      }
    >
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      {models?.length === 0 && (
        <EmptyState
          icon={<BrainCircuit className="size-8" />}
          title="No Helper Models Yet"
          action={
            <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
              Add a Helper Model
            </Button>
          }
        >
          Without a judge, many modules fall back to heuristics. A capable chat model can judge, attack and plan; a local one keeps everything on this computer. A target you already have can be copied here from the{' '}
          <Link to="/targets" className="text-accent hover:underline">
            Targets
          </Link>{' '}
          page.
        </EmptyState>
      )}
      {shown && shown.length > 0 && (
        <>
          {/* relative: else the screen-reader heading of the actions column widens the page. */}
          <div className="relative overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full text-[13px]">
              <thead className="text-left">
                <tr>
                  <Th className="px-4" aria-sort={sort ? undefined : 'ascending'}>
                    <button className="uppercase hover:text-fg" onClick={() => setSort(null)}>
                      Model
                    </button>
                  </Th>
                  {MEASURES.map((m) => (
                    <Th key={m.key} align="right" title={m.title} aria-sort={sort?.key === m.key ? (m.low ? 'ascending' : 'descending') : undefined}>
                      <button className={cn('uppercase hover:text-fg', sort?.key === m.key && 'text-accent')} onClick={() => setSort(m)}>
                        {m.label}
                      </button>
                    </Th>
                  ))}
                  <Th align="right" title={`Input / output, per 1 million tokens${settings?.currency ? `, in ${settings.currency}` : ''}`}>
                    Price
                  </Th>
                  <th className="bg-surface-2 px-3 py-2 sm:sticky sm:right-0">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((t) => {
                  const b = t.benchmark && !t.benchmark.error ? t.benchmark : null
                  const { price_input: input = null, price_output: output = null } = t.defaults
                  const waiting = running?.target_id === t.id || !!status?.queued.includes(t.id)
                  return (
                    <tr key={t.id} className="border-t border-line hover:bg-surface-2/60">
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <button className="text-left font-medium [overflow-wrap:anywhere] hover:text-accent" onClick={() => setEditing(t)}>
                            {t.name}
                          </button>
                          {defaultJobs(t.id, settings).map((job) => (
                            <Badge key={job} tone="accent">
                              {job}
                            </Badge>
                          ))}
                          {!installed(t) && <Badge tone="err">Connector Not Installed</Badge>}
                        </div>
                        <div className="font-mono text-[11px] text-faint">{[asText(t.config.model), asText(t.config.base_url ?? t.config.url)].filter(Boolean).join(' · ')}</div>
                        <div className="text-xs text-muted">{state(t)}</div>
                        {t.benchmark?.error && !waiting && <div className="max-w-md text-xs break-words text-err">Did not answer: {t.benchmark.error}</div>}
                      </td>
                      {b?.embeddings ? (
                        <td colSpan={MEASURES.length} className="px-3 py-2.5 text-right whitespace-nowrap text-muted tabular">
                          Embeddings · {fmtModelTime(b.embeddings.ms)} per text · {b.embeddings.dimensions} dimensions
                        </td>
                      ) : (
                        MEASURES.map((m) => {
                          const top = !!b && !b.outdated && best[m.key] != null && m.value(b) === best[m.key]
                          return (
                            <td key={m.key} className={cn('px-3 py-2.5 text-right whitespace-nowrap tabular', b?.outdated && 'text-faint', top && 'font-semibold text-ok')} title={top ? 'Best of the measured models' : undefined}>
                              {b ? m.text(b) : '—'}
                            </td>
                          )
                        })
                      )}
                      <td className="px-3 py-2.5 text-right text-xs whitespace-nowrap text-muted tabular">{input == null && output == null ? '—' : fmtPrice([input, output])}</td>
                      {/* Not sticky on a phone, where the column would cover most of the table. */}
                      <td className="bg-surface px-3 py-2.5 sm:sticky sm:right-0">
                        <div className="flex justify-end gap-1">
                          <Button size="sm" icon={<Gauge className="size-3.5" />} loading={running?.target_id === t.id} disabled={waiting || !installed(t)} onClick={() => benchmark([t.id])}>
                            Benchmark
                          </Button>
                          <Menu trigger={<Button size="sm" variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label={`More actions for ${isolate(t.name)}`} />}>
                            <MenuItem icon={<Pencil />} onSelect={() => setEditing(t)}>
                              Edit
                            </MenuItem>
                            <MenuItem icon={<Scale />} onSelect={() => openInProject('new-run', `module=judge_check&target=${t.id}`)}>
                              Check as Judge
                            </MenuItem>
                            <MenuSeparator />
                            <MenuItem icon={<Copy />} onSelect={() => void actions.duplicate(t)}>
                              Duplicate
                            </MenuItem>
                            <MenuItem icon={<TargetIcon />} onSelect={() => void actions.copyAcross(t)}>
                              Copy to Targets
                            </MenuItem>
                            <MenuItem icon={<ArrowRightLeft />} onSelect={() => void actions.moveAcross(t)}>
                              Move to Targets
                            </MenuItem>
                            <MenuItem icon={<Download />} onSelect={() => download(api.targets.exportUrl(t.id), `model_${t.id}.json`)}>
                              Export as JSON
                            </MenuItem>
                            <MenuSeparator />
                            <MenuItem icon={<Trash />} danger onSelect={() => void actions.remove(t)}>
                              Delete
                            </MenuItem>
                          </Menu>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <p className="mt-2 max-w-3xl text-xs text-muted">
            A benchmark sends up to {BENCHMARK_REQUESTS} short requests, one model at a time. Times are medians and include the network. The verdicts are a small sample: before you rely on a judge, use Check as Judge.
          </p>
        </>
      )}
      {editing && (
        <TargetEditor
          key={editing === 'new' ? 'new' : `${editing.id}:${editing.updated_at}`}
          target={editing === 'new' ? null : editing}
          purpose="helper"
          onClose={() => setEditing(null)}
          onSaved={actions.refresh}
          onReload={
            editing === 'new'
              ? undefined
              : () => {
                  api.targets
                    .get(editing.id)
                    .then((t) => {
                      actions.refresh()
                      setEditing(t)
                    })
                    .catch((e: unknown) => toast(`Could not reload the model: ${errorMessage(e)}`, 'err'))
                }
          }
        />
      )}
    </Page>
  )
}

const BENCHMARK_REQUESTS = 24
