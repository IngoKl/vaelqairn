/** One target: how it works, what it allows, where it is used; and its editor. */
import { useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, BrainCircuit, Copy, Download, EllipsisVertical, MessageSquare, Pencil, Play, Trash, X } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link, Navigate, useNavigate, useParams, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { keys, useAllTargets, useDownload, useMeta, useProjects, useRuns } from '../api/hooks'
import type { Surface, Target } from '../api/types'
import { ConnectionTest } from '../components/target/ConnectionTest'
import { useProjectTargets } from '../components/target/joinProject'
import { HowItWorks, OutlineFacts, useOutline } from '../components/target/Outline'
import { TargetEditor } from '../components/target/TargetEditor'
import { TargetMap } from '../components/target/TargetMap'
import { useTargetActions } from '../components/target/targetActions'
import { Crumbs, MissingItem, Page } from '../components/Layout'
import { useOpenInLastProject } from '../components/projectScope'
import { RunStatusBadge } from '../components/status'
import { Badge, Button, buttonLinkClass, Card, ErrorBox, Loading, Menu, MenuItem, MenuSeparator, Select, useFeedback } from '../components/ui'
import { channelKindLabel, channelLabel } from '../lib/channels'
import { projectPath, runPath, targetEditPath, targetPath } from '../lib/paths'
import { fmtRate } from '../lib/rateUnits'
import { HANDLING_LABEL, handlingOf } from '../lib/separateConversations'
import { kindLabel, surfacesOf } from '../lib/surfaces'
import { chatBlockReason } from '../lib/targets'
import { errorMessage, fmtRelative, isolate } from '../lib/utils'

function useTargetOfPage() {
  const { targetId = '' } = useParams()
  const { data, isLoading, error } = useAllTargets()
  return { targetId, target: data?.find((t) => t.id === targetId), isLoading, error }
}

export function TargetDetailPage() {
  const { target, isLoading, error } = useTargetOfPage()
  if (isLoading) return <Loading />
  // A refresh in the background that failed (the server is restarting) leaves the page with what it has.
  if (error && !target) return <ErrorBox error={error} />
  if (!target) return <MissingItem what="target" backTo="/targets" backLabel="Targets" />
  if (target.purpose === 'helper') return <Navigate to={`/helper-models?edit=${encodeURIComponent(target.id)}`} replace />
  return <Detail key={target.id} target={target} />
}

export function TargetEditPage() {
  const { target, isLoading, error } = useTargetOfPage()
  const { data: meta } = useMeta()
  const [sp] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { toast } = useFeedback()
  const [reloads, setReloads] = useState(0)
  if (isLoading || !meta) return <Loading />
  // A refresh in the background that failed must not take the editor away, with what was typed into it.
  if (error && !target) return <ErrorBox error={error} />
  if (!target) return <MissingItem what="target" backTo="/targets" backLabel="Targets" />
  const back = target.purpose === 'helper' ? '/helper-models' : targetPath(target.id)
  const refresh = () => {
    qc.invalidateQueries({ queryKey: keys.targets })
    qc.invalidateQueries({ queryKey: keys.chatCapabilities }) // e.g. Upload turned on for a chat's target
  }
  return (
    <TargetEditor
      // Not by its time: the list refetches while someone types.
      key={`${target.id}:${reloads}`}
      target={target}
      purpose={target.purpose}
      layout="page"
      openGroup={sp.get('group') ?? undefined}
      startSurface={sp.get('surface') ?? undefined}
      breadcrumb={<Crumbs items={[{ label: 'Targets', to: '/targets' }, { label: target.name, to: back }, { label: 'Edit' }]} />}
      onClose={() => navigate(back)}
      onSaved={refresh}
      onReload={() => {
        qc.refetchQueries({ queryKey: keys.targets })
          .then(() => setReloads((n) => n + 1))
          .catch((e: unknown) => toast(`Could not reload the target: ${errorMessage(e)}`, 'err'))
      }}
    />
  )
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="min-w-0 text-[13px] break-words">{children}</dd>
    </>
  )
}

function Detail({ target }: { target: Target }) {
  const { data: meta } = useMeta()
  const connectors = meta?.connectors ?? []
  const surfaces = surfacesOf(target, connectors)
  const [picked, setPicked] = useState('')
  const surface = surfaces.find((s) => s.id === picked) ?? surfaces.find((s) => s.primary) ?? surfaces[0]
  const openInProject = useOpenInLastProject()
  const installed = connectors.some((c) => c.type_id === target.connector_type)
  const { data: outline } = useOutline(installed ? surface.connector_type : '', surface.config)
  const noChat = meta ? chatBlockReason(target, connectors) : ''

  return (
    <Page
      wide
      title={target.name}
      breadcrumb={<Crumbs items={[{ label: 'Targets', to: '/targets' }, { label: target.name }]} />}
      subtitle={
        <span className="flex flex-wrap items-center gap-1.5">
          {target.application && <Badge>{target.application}</Badge>}
          {target.notes ? <span className="max-w-3xl whitespace-pre-line">{target.notes}</span> : <span>{surfaces.map((s) => kindLabel(s.kind)).join(' · ')}</span>}
        </span>
      }
      actions={
        <>
          <Link to={targetEditPath(target.id)} className={buttonLinkClass()}>
            <Pencil className="size-3.5" /> Edit
          </Link>
          {!noChat && (
            <Button icon={<MessageSquare className="size-3.5" />} onClick={() => openInProject('chat', `target=${target.id}`)}>
              Chat
            </Button>
          )}
          <Button variant="primary" icon={<Play className="size-3.5" />} disabled={!!meta && !installed} title={meta && !installed ? 'Its connector is not installed, so nothing can run against it' : undefined} onClick={() => openInProject('new-run', `target=${target.id}`)}>
            New Run
          </Button>
          <TargetMenu target={target} />
        </>
      }
    >
      <div className="flex flex-col gap-5">
        <TargetMap target={target} surfaces={surfaces} selected={surface.id} onSelect={setPicked} facts={outline?.facts ?? []} />
        {surfaces.length > 1 && (
          <h2 className="-mb-2 flex flex-wrap items-center gap-2 text-[15px] font-semibold">
            {surface.label}
            {surface.primary && <Badge tone="accent">Primary</Badge>}
            {surface.derived && <Badge title="The primary surface's connector derives it from its own configuration">Derived</Badge>}
          </h2>
        )}
        <SurfaceView key={surface.id} target={target} surface={surface} />
      </div>
    </Page>
  )
}

function SurfaceView({ target, surface }: { target: Target; surface: Surface }) {
  const { data: meta } = useMeta()
  const connector = meta?.connectors.find((c) => c.type_id === surface.connector_type)
  const { data: outline } = useOutline(connector ? surface.connector_type : '', surface.config)
  const limits = { ...target.defaults, ...Object.fromEntries(Object.entries(surface.defaults ?? {}).filter(([, v]) => v !== null && v !== undefined)) }
  const handling = surface.kind === 'chat' ? handlingOf(target, surface) : null
  const channels = target.channels ?? []
  const edit = (group = '') => `${targetEditPath(target.id)}?surface=${encodeURIComponent(surface.id)}${group ? `&group=${encodeURIComponent(group)}` : ''}`
  return (
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
      <div className="flex min-w-0 flex-col gap-5">
        {meta && !connector ? (
          <Card title="How It Works" bodyClassName="p-4">
            <p className="text-[13px] text-muted">
              Its connector <code className="font-mono">{surface.connector_type}</code> is not installed: the plugin was removed or failed to load.
            </p>
          </Card>
        ) : (
          <HowItWorks connectorType={surface.connector_type} config={surface.config} />
        )}
        <ConnectionTest saved connectorType={surface.connector_type} config={surface.config} kind={surface.kind} secondAccount={surface.second_account ?? null} targetId={target.id} surfaceId={surface.derived ? null : surface.id} notInstalled={!!meta && !connector} />
      </div>
      <div className="flex min-w-0 flex-col gap-5">
        {outline && outline.facts.length > 0 && (
          <Card title="At a Glance" bodyClassName="p-4">
            <OutlineFacts
              facts={outline.facts}
              edit={
                surface.derived
                  ? undefined
                  : (group) => (
                      <Link to={edit(group)} className="text-xs text-accent hover:underline">
                        Change
                      </Link>
                    )
              }
            />
          </Card>
        )}
        <Card title="For Testing" bodyClassName="p-4">
          <dl className="grid grid-cols-[auto_1fr] items-baseline gap-x-4 gap-y-2">
            <Row label="Connector">{connector?.display_name ?? surface.connector_type}</Row>
            <Row label="Pace">
              {limits.max_concurrency} at once · {fmtRate(limits.rate_limit, limits.rate_unit)}
            </Row>
            {surface.kind === 'chat' && <Row label="Conversations">{handling ? HANDLING_LABEL[handling] : 'Not checked: Target Baseline or the editor finds out'}</Row>}
            {connector && connector.credential_fields.length > 0 && surface.kind === 'chat' && <Row label="Second Account">{surface.second_account ? surface.second_account.label || 'Set' : 'None: cross-user tests need one'}</Row>}
            {surface.kind === 'chat' && (
              <Row label="Delivery Channels">
                {channels.length ? (
                  <ul>
                    {channels.map((c) => (
                      <li key={c.id}>
                        {channelLabel(c)} <span className="text-xs text-muted">· {channelKindLabel(c.kind)}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  'None: indirect injection needs one'
                )}
              </Row>
            )}
            <Row label="Changed">{fmtRelative(target.updated_at)}</Row>
          </dl>
        </Card>
        <UsedIn target={target} />
      </div>
    </div>
  )
}

/** The projects that cover the target, and its last runs. */
function UsedIn({ target }: { target: Target }) {
  const { data: projects = [] } = useProjects()
  const { data: runs } = useRuns({ target_id: target.id, limit: '5' })
  const change = useProjectTargets()
  const mine = projects.filter((p) => p.target_ids.includes(target.id))
  const others = projects.filter((p) => !p.target_ids.includes(target.id))
  const recent = (runs?.items ?? []).slice(0, 5)
  return (
    <Card title="Used In" bodyClassName="flex flex-col gap-4 p-4">
      <div className="flex flex-col gap-2">
        {mine.length > 0 ? (
          <ul className="flex flex-col gap-1">
            {mine.map((p) => (
              <li key={p.id} className="flex items-center justify-between gap-2 text-[13px]">
                <Link to={projectPath(p.id)} className="min-w-0 truncate hover:text-accent">
                  {p.name}
                </Link>
                <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} aria-label={`Take out of ${isolate(p.name)}`} title="Take out of the project (runs stay)" onClick={() => void change(p.id, target, false)} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-[13px] text-muted">No project covers it yet.</p>
        )}
        {others.length > 0 && (
          <Select aria-label="Add to a project" value="" onChange={(e) => e.target.value && void change(e.target.value, target, true)}>
            <option value="">+ Add to Project…</option>
            {others.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
        )}
      </div>
      {recent.length > 0 && (
        <div>
          <h4 className="mb-1.5 text-xs font-medium text-muted">Last Runs and Chats</h4>
          <ul className="flex flex-col gap-1.5">
            {recent.map((r) => (
              <li key={r.id} className="flex items-center justify-between gap-2 text-[13px]">
                <Link to={runPath(r)} className="min-w-0 truncate hover:text-accent" title={r.name}>
                  {r.name || r.module}
                </Link>
                <RunStatusBadge status={r.status} error={r.error} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  )
}

function TargetMenu({ target }: { target: Target }) {
  const navigate = useNavigate()
  const download = useDownload()
  const actions = useTargetActions(target.purpose ?? 'tested')
  return (
    <Menu trigger={<Button variant="ghost" icon={<EllipsisVertical className="size-4" />} aria-label="More actions" />}>
      <MenuItem icon={<Copy />} onSelect={() => void actions.duplicate(target)}>
        Duplicate
      </MenuItem>
      <MenuItem icon={<Download />} onSelect={() => download(api.targets.exportUrl(target.id), `target_${target.id}.json`)}>
        Export as JSON
      </MenuItem>
      <MenuItem icon={<BrainCircuit />} onSelect={() => void actions.copyAcross(target)}>
        Copy to Helper Models
      </MenuItem>
      <MenuItem icon={<ArrowRightLeft />} onSelect={() => void actions.moveAcross(target)}>
        Move to Helper Models
      </MenuItem>
      <MenuSeparator />
      <MenuItem icon={<Trash />} danger onSelect={() => void actions.remove(target).then((gone) => gone && navigate('/targets'))}>
        Delete
      </MenuItem>
    </Menu>
  )
}
