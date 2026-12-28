import { useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, BrainCircuit, Copy, Download, EllipsisVertical, Pencil, Play, Plug, Plus, Search, Trash, Upload, Zap } from 'lucide-react'
import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useDownload, useMeta, useHelperModels, useProjects, useTargets } from '../api/hooks'
import type { Target } from '../api/types'
import { CurlImportButton } from '../components/curlImportButton'
import { PracticeTargets } from '../components/practiceTargets'
import { useTargetActions } from '../components/targetActions'
import { TargetEditor } from '../components/targetEditor'
import { Page } from '../components/Layout'
import { Badge, Button, EmptyState, ErrorBox, Input, Loading, Menu, MenuItem, MenuSeparator, Select, useFeedback, Th } from '../components/ui'
import { useOpenInLastProject } from '../components/projectScope'
import { projectPath } from '../lib/paths'
import { kindLabel } from '../lib/surfaces'
import { byApplication, chatBlockReason, searchTargets } from '../lib/targets'
import { fmtRate } from '../lib/rateUnits'
import { asText, errorMessage, fmtRelative, isolate, plural } from '../lib/utils'

function endpointOf(t: Target): string {
  const c = t.config
  return asText(c.base_url ?? c.url) || (t.connector_type === 'mock' ? 'in-process' : '')
}

function modelOf(t: Target): string {
  const m = t.config.model
  return typeof m === 'string' ? m : ''
}

export function TargetsPage() {
  const { data: targets, isLoading, error } = useTargets()
  const { data: models = [] } = useHelperModels()
  const navigate = useNavigate()
  const { data: meta } = useMeta()
  const qc = useQueryClient()
  const openInProject = useOpenInLastProject()
  const download = useDownload()
  const { toast } = useFeedback()
  const [editing, setEditing] = useState<Target | 'new' | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  // Deep link from a run (``/targets?edit=<id>``): open that target's editor once the list has loaded.
  const [sp, setSp] = useSearchParams()
  const editParam = sp.get('edit')
  const openFromLink = useEffectEvent((id: string, list: Target[]) => {
    const t = list.find((x) => x.id === id)
    if (t) setEditing(t)
    else if (models.some((x) => x.id === id)) {
      void navigate(`/helper-models?edit=${encodeURIComponent(id)}`, { replace: true })
      return
    }
    else toast('That target no longer exists', 'err')
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        next.delete('edit')
        return next
      },
      { replace: true },
    )
  })
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- follows the URL (with a toast and a URL rewrite), once the list has loaded
    if (editParam && targets) openFromLink(editParam, targets)
  }, [editParam, targets])

  // Project filter (``/targets?project=<id>``): the targets a project covers, in the project's order.
  const { data: projects } = useProjects()
  const projectFilter = sp.get('project') ?? ''
  const filterProject = projects?.find((p) => p.id === projectFilter)
  const inScope = filterProject && targets ? filterProject.target_ids.map((id) => targets.find((t) => t.id === id)).filter((t): t is Target => !!t) : targets
  const [q, setQ] = useState('')
  const shown = inScope && searchTargets(inScope, q, meta?.connectors ?? [])
  const groups = byApplication(shown ?? [])
  const setProjectFilter = (id: string) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (id) next.set('project', id)
        else next.delete('project')
        return next
      },
      { replace: true },
    )

  const refresh = () => {
    qc.invalidateQueries({ queryKey: keys.targets })
    qc.invalidateQueries({ queryKey: keys.chatCapabilities }) // e.g. Upload turned on for a chat's target
  }

  // Arrived from "Create the Project, Then a Target" (``/targets?join=<project id>``): a target created
  // here joins that project, as one added on its overview does.
  const joinId = sp.get('join') ?? ''
  const joinProject = projects?.find((p) => p.id === joinId)
  const joinCreated = async (t: Target) => {
    if (!joinId) return
    try {
      const p = await api.projects.get(joinId) // its current targets, not a cached list
      if (!p.target_ids.includes(t.id)) await api.projects.patch(p.id, { target_ids: [...p.target_ids, t.id], expected: { target_ids: p.target_ids } })
      qc.invalidateQueries({ queryKey: keys.projects })
      qc.invalidateQueries({ queryKey: keys.project(p.id) })
      toast(`Added “${t.name}” to “${p.name}”`, 'ok')
    } catch (e) {
      toast(`Could not add “${t.name}” to the project: ${errorMessage(e)}`, 'err')
    }
  }

  const actions = useTargetActions('tested', (t) => void joinCreated(t))

  return (
    <Page
      title="Targets"
      subtitle="The AI systems you evaluate. A target holds its surfaces (a chat assistant, the bare model API, MCP servers, the website), each a connector with its configuration, and default pacing."
      actions={
        <>
          <input
            ref={fileRef}
            type="file"
            name="target-import"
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
          <CurlImportButton
            onCreated={(t) => {
              refresh()
              void joinCreated(t)
              setEditing(t)
            }}
          />
          <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
            New Target
          </Button>
        </>
      }
    >
      {isLoading && <Loading />}
      <ErrorBox error={error} />
      {joinProject && (
        <p className="mb-3 text-[13px] text-muted">
          Targets you create or import here join <strong className="text-fg">{joinProject.name}</strong>.{' '}
          <Link to={projectPath(joinProject.id)} className="text-accent hover:underline">
            Back to the Project
          </Link>
        </p>
      )}
      {targets?.length === 0 && (
        <EmptyState
          icon={<Plug className="size-8" />}
          title="No Targets Yet"
          action={
            <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
              Create a Target
            </Button>
          }
          footer={<PracticeTargets onAdded={(t) => void joinCreated(t)} />}
        >
          Connect an OpenAI-compatible endpoint, a chatbot that talks over HTTP or a WebSocket, or a plugin connector. Import from cURL or HAR turns a request copied from the browser, or a recording of the page, into a target.
        </EmptyState>
      )}
      {targets && targets.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="relative w-64 max-w-full">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
            <Input className="pl-8" placeholder="Search targets…" aria-label="Search targets" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          {(projects?.length ?? 0) > 0 && (
          <Select className="w-64" value={filterProject ? projectFilter : ''} onChange={(e) => setProjectFilter(e.target.value)} aria-label="Filter targets by project">
            <option value="">All Projects</option>
            {projects?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.target_ids.length})
              </option>
            ))}
          </Select>
          )}
          {filterProject && (
            <span className="text-xs text-muted">
              {inScope?.length ?? 0} of {targets.length} targets ·{' '}
              <Link to={projectPath(filterProject.id)} className="text-accent hover:underline">
                Add or Remove on the Project&apos;s Overview
              </Link>
            </span>
          )}
        </div>
      )}
      {q.trim() && inScope && inScope.length > 0 && shown?.length === 0 && (
        <p className="text-[13px] text-muted">No target matches “{q}”.</p>
      )}
      {filterProject && inScope?.length === 0 && targets && targets.length > 0 && (
        <p className="text-[13px] text-muted">
          “{filterProject.name}” covers no targets yet. Add them on the{' '}
          <Link to={projectPath(filterProject.id)} className="text-accent hover:underline">
            Project&apos;s Overview
          </Link>
          .
        </p>
      )}
      {shown && shown.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface">
          <table className="w-full text-[13px]">
            <thead className="bg-surface-2 text-left text-[11px] tracking-wide text-muted uppercase">
              <tr>
                <Th className="px-4">Name</Th>
                <Th className="hidden sm:table-cell">Connector</Th>
                {/* Narrow windows drop the detail columns, so the row actions stay in view without scrolling. */}
                <Th className="hidden lg:table-cell">Endpoint</Th>
                <Th className="hidden xl:table-cell">Pacing</Th>
                <Th className="hidden xl:table-cell">Updated</Th>
                {/* Sticky: Run and the row menu stay in view when the table still scrolls sideways. */}
                <th className="sticky right-0 w-40 bg-surface-2 px-3 py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            {groups.map((g) => (
            <tbody key={g.application}>
              {(groups.length > 1 || g.application) && (
                <tr className="border-t border-line bg-surface-2/60">
                  <th scope="rowgroup" colSpan={6} className="px-4 py-1.5 text-left text-[11.5px] font-medium text-muted">
                    {g.application || 'No Application'} <span className="font-normal text-faint tabular">· {plural(g.targets.length, 'Target')}</span>
                  </th>
                </tr>
              )}
              {g.targets.map((t) => {
                const conn = meta?.connectors.find((c) => c.type_id === t.connector_type)
                const missing = !!meta && !conn
                const noChat = meta ? chatBlockReason(t, meta.connectors) : ''
                const others = (t.surfaces ?? []).filter((s) => !s.primary)
                return (
                  <tr key={t.id} className="border-t border-line hover:bg-surface-2/60">
                    <td className="px-4 py-2.5">
                      {/* text-left: a button centres its text, so a name that wraps would look indented. */}
                      <button className="min-w-32 text-left font-medium [overflow-wrap:anywhere] hover:text-accent" onClick={() => setEditing(t)}>
                        {t.name}
                      </button>
                      {t.notes && <div className="w-0 min-w-full max-w-64 truncate text-xs text-muted">{t.notes}</div>}
                      {/* The Endpoint column is hidden on narrow windows: its address moves under the name. */}
                      {endpointOf(t) && <div className="w-0 min-w-full max-w-64 truncate font-mono text-[11px] text-faint lg:hidden">{endpointOf(t)}</div>}
                    </td>
                    <td className="hidden px-3 py-2.5 sm:table-cell">
                      <div className="flex flex-wrap items-center gap-1">
                      <Badge
                        tone={conn ? (conn.source === 'builtin' ? 'neutral' : 'accent') : 'err'}
                        title={conn ? (conn.source === 'builtin' ? 'Built-in connector' : `Plugin connector (${conn.source})`) : 'This connector is not installed: its plugin is missing or failed to load. Restore the plugin to use this target.'}
                      >
                        {conn?.display_name ?? `${t.connector_type} (Not Installed)`}
                      </Badge>
                      {t.second_account && (
                        <Badge tone="accent" title={`Second account: ${isolate(t.second_account.label)}`}>
                          2 Accounts
                        </Badge>
                      )}
                      {others.length > 0 && (
                        <Badge tone="accent" title={`Other surfaces: ${others.map((s) => `${isolate(s.label)} (${kindLabel(s.kind)})`).join(', ')}`}>
                          +{others.length} Surface{others.length === 1 ? '' : 's'}
                        </Badge>
                      )}
                      </div>
                    </td>
                    <td className="hidden max-w-60 px-3 py-2.5 font-mono text-xs text-muted lg:table-cell" title={[endpointOf(t), modelOf(t)].filter(Boolean).join(' · ')}>
                      <div className="truncate">{endpointOf(t) || '—'}</div>
                      {modelOf(t) && <div className="truncate text-faint">{modelOf(t)}</div>}
                    </td>
                    <td className="hidden px-3 py-2.5 text-xs whitespace-nowrap text-muted tabular xl:table-cell">
                      {t.defaults.max_concurrency} parallel · {fmtRate(t.defaults.rate_limit, t.defaults.rate_unit)}
                    </td>
                    <td className="hidden px-3 py-2.5 text-xs whitespace-nowrap text-muted xl:table-cell">{fmtRelative(t.updated_at)}</td>
                    <td className="sticky right-0 bg-surface px-3 py-2.5">
                      <div className="flex justify-end gap-1">
                        <Button
                          size="sm"
                          icon={<Play className="size-3.5" />}
                          disabled={missing}
                          title={missing ? 'Its connector is not installed, so nothing can run against it' : undefined}
                          onClick={() => openInProject('new-run', `target=${t.id}`)}
                        >
                          Run
                        </Button>
                        <Button size="sm" className="hidden sm:inline-flex" icon={<Pencil className="size-3.5" />} aria-label={`Edit ${isolate(t.name)}`} onClick={() => setEditing(t)} />
                        <Menu trigger={<Button size="sm" variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label={`More actions for ${isolate(t.name)}`} />}>
                          <MenuItem
                            icon={<Copy />}
                            onSelect={() => void actions.duplicate(t)}
                          >
                            Duplicate
                          </MenuItem>
                          <MenuItem icon={<BrainCircuit />} onSelect={() => void actions.copyAcross(t)}>
                            Copy to Helper Models
                          </MenuItem>
                          <MenuItem icon={<ArrowRightLeft />} onSelect={() => void actions.moveAcross(t)}>
                            Move to Helper Models
                          </MenuItem>
                          <MenuItem icon={<Download />} onSelect={() => download(api.targets.exportUrl(t.id), `target_${t.id}.json`)}>
                            Export as JSON
                          </MenuItem>
                          <MenuItem icon={<Zap />} disabled={!!noChat} onSelect={() => openInProject('chat', `target=${t.id}`)}>
                            <span title={noChat || undefined}>Chat with It</span>
                          </MenuItem>
                          {noChat && <div className="max-w-56 px-2 pb-1 text-[11px] text-muted">{noChat}.</div>}
                          <MenuSeparator />
                          <MenuItem
                            icon={<Trash />}
                            danger
                            onSelect={() => void actions.remove(t)}
                          >
                            Delete
                          </MenuItem>
                        </Menu>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
            ))}
          </table>
        </div>
      )}
      {editing && (
        <TargetEditor
          // A reloaded target opens a fresh editor.
          key={editing === 'new' ? 'new' : `${editing.id}:${editing.updated_at}`}
          target={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(t, created) => {
            refresh()
            if (created) void joinCreated(t)
          }}
          onReload={
            editing === 'new'
              ? undefined
              : () => {
                  api.targets
                    .get(editing.id)
                    .then((t) => {
                      refresh()
                      setEditing(t)
                    })
                    .catch((e: unknown) => toast(`Could not reload the target: ${errorMessage(e)}`, 'err'))
                }
          }
        />
      )}
    </Page>
  )
}
